use super::*;

#[tokio::test]
async fn resident_dns_stale_returns_under_servfail_but_does_not_resurrect_negative_answers() {
    for negative_rcode in [3, 0] {
        assert_stale_superseded_by_negative_answer(negative_rcode).await;
    }
}

async fn assert_stale_superseded_by_negative_answer(negative_rcode: u8) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let mut query = [0; 512];
        for rcode in [2, negative_rcode, 2] {
            let (len, client) = socket.recv_from(&mut query).await.unwrap();
            let mut response = query[..len].to_vec();
            response[2] = 0x81;
            response[3] = 0x80 | rcode;
            socket.send_to(&response, client).await.unwrap();
        }
    });
    let mut plan = ResidentDnsPlan::asis(0);
    plan.cache = Arc::new(ResidentDnsRuntimeCache::with_stale_retention(30));
    let request = DnsPacketView::parse(QUERY).unwrap();
    let key =
        dns_response_cache_key_for_request_action(&request, &ResidentDnsRequestAction::AsIs, addr)
            .unwrap();
    seed_cache(
        &plan.cache,
        &key,
        unix_now() - 61,
        &a_response([203, 0, 113, 42]),
        None,
    );
    let stale = time::timeout(
        Duration::from_secs(3),
        handle_resident_dns_udp_async(&plan, addr, QUERY),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(stale[3] & 0x0f, 0);
    assert_eq!(&stale[stale.len() - 4..], &[203, 0, 113, 42]);
    assert_eq!(
        DnsPacketView::parse(&stale)
            .unwrap()
            .answers()
            .next()
            .unwrap()
            .unwrap()
            .ttl(),
        0,
    );
    let negative = handle_resident_dns_udp_async(&plan, addr, QUERY)
        .await
        .unwrap();
    assert_eq!(negative[3] & 0x0f, negative_rcode);
    assert_eq!(DnsPacketView::parse(&negative).unwrap().answer_count(), 0);
    let failed = handle_resident_dns_udp_async(&plan, addr, QUERY)
        .await
        .unwrap();
    assert_eq!(failed[3] & 0x0f, 2);
    assert!(plan.cache.stale_response(&key, &request).is_none());
    upstream.await.unwrap();
}

#[test]
fn resident_dns_stale_does_not_reuse_fixed_ttl_zero_or_cross_scope() {
    let request = DnsPacketView::parse(QUERY).unwrap();
    let cache = ResidentDnsRuntimeCache::with_stale_retention(30);
    let key = test_asis_cache_key(&request);
    let now = unix_now();
    let response = a_response([203, 0, 113, 42]);
    seed_cache(&cache, &key, now - 1, &response, Some(0));
    assert!(cache.stale_response(&key, &request).is_none());

    seed_cache(&cache, &key, now - 3, &response, Some(2));
    assert!(cache.stale_response(&key, &request).is_some());
    let other = test_scoped_cache_key(&request, ResidentDnsResponseCacheScope::Reject);
    assert!(cache.stale_response(&other, &request).is_none());
    let snapshot = cache.snapshot_for_reload().unwrap();
    assert_eq!(snapshot.entry_count(), 1);
    let restored = ResidentDnsRuntimeCache::with_stale_retention(30);
    assert_eq!(restored.restore_reload_snapshot(&snapshot).unwrap(), 1);
    let mut out = Vec::new();
    assert!(
        !restored
            .lookup_response_into(&key, &request, false, &mut out)
            .unwrap()
    );
    assert!(restored.stale_response(&key, &request).is_some());

    seed_cache(&cache, &key, now - 34, &response, Some(2));
    assert!(cache.stale_response(&key, &request).is_none());
}

#[tokio::test]
async fn resident_dns_coalesces_transparent_and_local_listener_queries() {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = socket.local_addr().unwrap();
    let server = async move {
        let mut query = [0; 512];
        let (n, peer) = socket.recv_from(&mut query).await.unwrap();
        time::sleep(Duration::from_millis(40)).await;
        socket
            .send_to(&a_response_for_query(&query[..n], [203, 0, 113, 44]), peer)
            .await
            .unwrap();
        assert!(
            time::timeout(Duration::from_millis(60), socket.recv_from(&mut query))
                .await
                .is_err()
        );
    };
    let mut plan = ResidentDnsPlan::asis(0);
    plan.request_default_action = ResidentDnsRequestAction::Upstream(
        routing::parse_dns_upstream(0, "fixture", &format!("udp://{target}"), target, 0).unwrap(),
    );
    let mut local = QUERY.to_vec();
    local[1] = local[1].wrapping_add(1);
    let (transparent, listener, _) = tokio::join!(
        handle_resident_dns_udp_async(&plan, target, QUERY),
        handle_resident_dns_local_udp_trace_async(&plan, target, &local),
        server,
    );
    assert_eq!(&transparent.unwrap()[..2], &QUERY[..2]);
    assert_eq!(&listener.unwrap().response[..2], &local[..2]);
    assert_eq!(plan.cache.cache_metrics()["flightFollowersJoined"], 1);
    assert_eq!(plan.cache.cache_metrics()["upstreamExchanges"], 1);
}

#[tokio::test]
async fn resident_dns_stale_serves_a_transport_failure_then_accepts_a_new_address() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let mut plan = ResidentDnsPlan::asis(0);
    plan.cache = Arc::new(ResidentDnsRuntimeCache::with_stale_retention(30));
    let request = DnsPacketView::parse(QUERY).unwrap();
    let key = dns_response_cache_key_for_request_action(
        &request,
        &ResidentDnsRequestAction::AsIs,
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

    let server = async {
        let (first, _) = listener.accept().await.unwrap();
        drop(first);
        let (mut stream, _) = listener.accept().await.unwrap();
        let size = stream.read_u16().await.unwrap();
        let mut query = vec![0; usize::from(size)];
        stream.read_exact(&mut query).await.unwrap();
        let response = a_response_for_query(&query, [203, 0, 113, 2]);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    };
    let client = async {
        let stale = handle_resident_dns_tcp_async(&plan, target, QUERY)
            .await
            .unwrap();
        assert!(stale.ends_with(&[203, 0, 113, 1]));
        let fresh = handle_resident_dns_tcp_async(&plan, target, QUERY)
            .await
            .unwrap();
        assert!(fresh.ends_with(&[203, 0, 113, 2]));
        let cached = handle_resident_dns_tcp_async(&plan, target, QUERY)
            .await
            .unwrap();
        assert!(cached.ends_with(&[203, 0, 113, 2]));
    };
    time::timeout(Duration::from_secs(5), async {
        tokio::join!(client, server)
    })
    .await
    .unwrap();
    assert_eq!(plan.cache.cache_metrics()["staleHits"], 1);
}
