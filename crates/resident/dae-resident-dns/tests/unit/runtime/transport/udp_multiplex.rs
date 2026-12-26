use super::*;
use crate::runtime::tests::{a_response_for_query, single_answer, test_udp_upstream};
use dae_resident_core::RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE;

const LEGACY_DNS_RESPONSE_READ_LIMIT: usize = 4096;

fn test_metrics() -> Arc<ResidentDataplaneMetrics> {
    Arc::new(ResidentDataplaneMetrics::default())
}

fn test_pending_capacity() -> usize {
    ResidentDnsUdpRuntimeConfig::standalone().pending_limit
}

fn test_attempt_timeout() -> Duration {
    ResidentDnsUdpRuntimeConfig::standalone().attempt_timeout
}

#[test]
fn udp_request_id_allocator_enforces_capacity_and_releases_ids() {
    let mut allocator = DnsRequestIdAllocator::default();
    let now = time::Instant::now();
    let first = allocator.allocate_at(1, now).unwrap();
    assert!(allocator.allocate_at(1, now).is_err());
    assert!(allocator.is_occupied(first));

    allocator.release_at(first, now);
    assert!(!allocator.is_occupied(first));
    assert!(allocator.is_quarantined(first));
    allocator.next_test_id = Some(first);
    let second = allocator.allocate_at(1, now).unwrap();
    assert_ne!(second, first);
    allocator.release_at(second, now);

    let after_quarantine = now + test_attempt_timeout();
    allocator.reap_quarantine(after_quarantine);
    assert!(!allocator.is_quarantined(first));
    allocator.next_test_id = Some(first);
    assert_eq!(allocator.allocate_at(1, after_quarantine).unwrap(), first);
}

#[test]
fn udp_deadline_cleanup_ignores_stale_generation_for_reused_id() {
    let mut allocator = DnsRequestIdAllocator::default();
    let id = allocator.allocate(test_pending_capacity()).unwrap();
    let mut pending = HashMap::new();
    let mut deadlines = VecDeque::new();
    let now = time::Instant::now();
    let live_deadline = now + test_attempt_timeout();
    let (response, _receiver) = tokio::sync::oneshot::channel();

    pending.insert(
        id,
        PendingUdpRequest {
            upstream_id: id,
            original_id: id,
            generation: 2,
            deadline: live_deadline,
            questions: PendingQuestions::Other(Vec::new()),
            response,
        },
    );
    deadlines.push_back(PendingUdpDeadline {
        id,
        generation: 1,
        deadline: now,
    });
    deadlines.push_back(PendingUdpDeadline {
        id,
        generation: 2,
        deadline: live_deadline,
    });

    expire_pending_udp_requests(
        &mut pending,
        &mut deadlines,
        &mut allocator,
        &test_metrics(),
    );

    assert!(pending.contains_key(&id));
    assert!(allocator.is_occupied(id));
    assert_eq!(
        next_udp_multiplex_deadline(&mut deadlines, &pending),
        Some(live_deadline)
    );
}

#[test]
fn udp_multiplex_validation_rejects_question_mismatch() {
    const UPSTREAM_ID: u16 = 0x5151;
    const ORIGINAL_ID: u16 = 0x1515;
    const EXPECTED_QNAME: &str = "expected.example";
    const DIFFERENT_QNAME: &str = "different.example";

    let expected_query = build_dns_query_packet(ORIGINAL_ID, EXPECTED_QNAME, DNS_QTYPE_A).unwrap();
    let expected_view = DnsPacketView::parse(&expected_query).unwrap();
    let (response, _receiver) = tokio::sync::oneshot::channel();
    let pending = PendingUdpRequest {
        upstream_id: UPSTREAM_ID,
        original_id: ORIGINAL_ID,
        generation: 1,
        deadline: time::Instant::now() + test_attempt_timeout(),
        questions: pending_dns_questions(&expected_view),
        response,
    };
    let mut matching = a_response_for_query(&expected_query, [192, 0, 2, 1]);
    matching[..2].copy_from_slice(&UPSTREAM_ID.to_be_bytes());
    matching[13].make_ascii_uppercase();
    assert!(validate_and_restore_udp_multiplex_response(&pending, &matching).is_ok());
    for offset in [expected_query.len() - 1, expected_query.len() - 3, 0] {
        let mut wrong = matching.clone();
        wrong[offset] ^= 1;
        assert!(validate_and_restore_udp_multiplex_response(&pending, &wrong).is_err());
    }
    let different_query =
        build_dns_query_packet(UPSTREAM_ID, DIFFERENT_QNAME, DNS_QTYPE_A).unwrap();
    let different_response = a_response_for_query(&different_query, [192, 0, 2, 1]);

    assert!(validate_and_restore_udp_multiplex_response(&pending, &different_response).is_err());
}

#[tokio::test]
async fn mismatched_late_response_does_not_remove_reused_pending_id() {
    let mut allocator = DnsRequestIdAllocator::default();
    let upstream_id = allocator.allocate(test_pending_capacity()).unwrap();
    let original_id = 0x4141;
    let expected_query =
        build_dns_query_packet(original_id, "current.example", DNS_QTYPE_A).unwrap();
    let expected_view = DnsPacketView::parse(&expected_query).unwrap();
    let (response, receiver) = tokio::sync::oneshot::channel();
    let mut pending = HashMap::from([(
        upstream_id,
        PendingUdpRequest {
            upstream_id,
            original_id,
            generation: 2,
            deadline: time::Instant::now() + test_attempt_timeout(),
            questions: pending_dns_questions(&expected_view),
            response,
        },
    )]);
    let stale_query = build_dns_query_packet(upstream_id, "stale.example", DNS_QTYPE_A).unwrap();
    let stale_response = a_response_for_query(&stale_query, [192, 0, 2, 1]);

    let metrics = test_metrics();
    handle_udp_multiplex_response(&mut pending, &mut allocator, &stale_response, &metrics);
    assert!(pending.contains_key(&upstream_id));
    assert!(allocator.is_occupied(upstream_id));

    let mut current_query = expected_query.clone();
    rewrite_dns_packet_id_in_place(&mut current_query, upstream_id);
    let current_response = a_response_for_query(&current_query, [192, 0, 2, 2]);
    handle_udp_multiplex_response(&mut pending, &mut allocator, &current_response, &metrics);
    assert!(!pending.contains_key(&upstream_id));
    assert!(!allocator.is_occupied(upstream_id));
    let restored = receiver.await.unwrap().unwrap();
    assert_eq!(&restored[0..2], &original_id.to_be_bytes());
}

#[tokio::test]
async fn udp_multiplex_handles_out_of_order_responses() {
    let (upstream, target) = test_udp_upstream().await;
    let server = tokio::spawn(async move {
        let mut first = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let mut second = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let (first_len, peer) = upstream.recv_from(&mut first).await.unwrap();
        let (second_len, _) = upstream.recv_from(&mut second).await.unwrap();
        let first_response = a_response_for_query(&first[..first_len], [192, 0, 2, 1]);
        let second_response = a_response_for_query(&second[..second_len], [192, 0, 2, 2]);
        upstream.send_to(&second_response, peer).await.unwrap();
        upstream.send_to(&first_response, peer).await.unwrap();
    });
    let handle = open_udp_multiplex_handle(target, 0).await.unwrap();
    let first = build_dns_query_packet(0x1111, "first.example", DNS_QTYPE_A).unwrap();
    let second = build_dns_query_packet(0x2222, "second.example", DNS_QTYPE_A).unwrap();
    let (first_response, second_response) =
        tokio::join!(handle.exchange(&first), handle.exchange(&second));

    assert_eq!(&first_response.unwrap()[0..2], &0x1111_u16.to_be_bytes());
    assert_eq!(&second_response.unwrap()[0..2], &0x2222_u16.to_be_bytes());
    server.await.unwrap();
}

#[tokio::test]
async fn udp_multiplex_batches_only_requests_already_ready_in_its_bounded_queue() {
    let (upstream, target) = test_udp_upstream().await;
    let server = tokio::spawn(async move {
        let mut request = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        for _ in 0..8 {
            let (read, peer) = upstream.recv_from(&mut request).await.unwrap();
            let response = a_response_for_query(&request[..read], [192, 0, 2, 10]);
            upstream.send_to(&response, peer).await.unwrap();
        }
    });
    let mut runtime = ResidentDnsUdpRuntimeConfig::standalone();
    runtime.queue_depth = 16;
    runtime.pending_limit = 16;
    runtime.inflight_window = 16;
    runtime.send_batch_limit = 16;
    let metrics = test_metrics();
    let handle = open_udp_multiplex_handle_with_config(target, 0, &runtime, Arc::clone(&metrics))
        .await
        .unwrap();
    let mut responses = Vec::new();
    for index in 0..8_u16 {
        let payload = build_dns_query_packet(index, "batch.example", DNS_QTYPE_A).unwrap();
        let permit = handle.payload_admission.try_acquire(payload.len()).unwrap();
        let (response, receiver) = tokio::sync::oneshot::channel();
        handle
            .sender
            .try_send(UdpMultiplexRequest {
                ticket: Arc::new(AtomicU64::new(0)),
                payload,
                deadline: time::Instant::now() + Duration::from_secs(2),
                _payload_admission: permit,
                response,
            })
            .unwrap();
        responses.push(receiver);
    }
    for response in responses {
        response.await.unwrap().unwrap();
    }
    server.await.unwrap();
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["dnsUdpSendDatagrams"], 8);
    assert_eq!(snapshot["dnsUdpRecvDatagrams"], 8);
    if !cfg!(feature = "test-scalar-udp-send") {
        assert!(snapshot["dnsUdpSendBatches"].as_u64().unwrap() >= 1);
        assert!(snapshot["dnsUdpSendBatchMax"].as_u64().unwrap() >= 2);
        assert!(snapshot["dnsUdpSendSyscalls"].as_u64().unwrap() < 8);
    }
}

#[tokio::test]
async fn udp_multiplex_discards_stale_response() {
    let (upstream, target) = test_udp_upstream().await;
    let server = tokio::spawn(async move {
        let mut request = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let (read, peer) = upstream.recv_from(&mut request).await.unwrap();
        let mut stale = a_response_for_query(&request[..read], [192, 0, 2, 1]);
        stale[0..2].copy_from_slice(&0xffff_u16.to_be_bytes());
        let response = a_response_for_query(&request[..read], [192, 0, 2, 2]);
        upstream.send_to(&stale, peer).await.unwrap();
        upstream.send_to(&response, peer).await.unwrap();
    });
    let handle = open_udp_multiplex_handle(target, 0).await.unwrap();
    let query = build_dns_query_packet(0x3333, "stale.example", DNS_QTYPE_A).unwrap();
    let response = handle.exchange(&query).await.unwrap();

    assert_eq!(&response[0..2], &0x3333_u16.to_be_bytes());
    server.await.unwrap();
}

#[tokio::test]
async fn udp_multiplex_preserves_response_larger_than_legacy_buffer() {
    let (upstream, target) = test_udp_upstream().await;
    let server = tokio::spawn(async move {
        let mut request = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let (read, peer) = upstream.recv_from(&mut request).await.unwrap();
        let response = large_dns_response_for_query(&request[..read]);
        assert!(response.len() > LEGACY_DNS_RESPONSE_READ_LIMIT);
        upstream.send_to(&response, peer).await.unwrap();
    });
    let handle = open_udp_multiplex_handle(target, 0).await.unwrap();
    let query = build_dns_query_packet(0x5151, "large.example", DNS_QTYPE_A).unwrap();
    let response = handle.exchange(&query).await.unwrap();

    assert!(response.len() > LEGACY_DNS_RESPONSE_READ_LIMIT);
    assert_eq!(&response[0..2], &0x5151_u16.to_be_bytes());
    server.await.unwrap();
}

#[tokio::test]
async fn udp_multiplex_queue_saturation_fails_with_a_bounded_wait_and_counter() {
    let (upstream, target) = test_udp_upstream().await;
    let mut runtime = ResidentDnsUdpRuntimeConfig::standalone();
    runtime.actor_worker_threads = 1;
    runtime.queue_depth = 1;
    runtime.pending_limit = 1;
    runtime.attempts = 1;
    runtime.attempt_timeout = Duration::from_secs(5);
    let attempt_timeout = runtime.attempt_timeout;
    let metrics = test_metrics();
    let executor = Arc::new(ResidentDnsUdpActorExecutor::new(
        runtime,
        Arc::clone(&metrics),
    ));
    let handle = executor.open_handle(target, 0).await.unwrap();
    let first_query = build_dns_query_packet(0x7101, "first-full.example", DNS_QTYPE_A).unwrap();
    let first_handle = handle.clone();
    let first = tokio::spawn(async move { first_handle.exchange_once(&first_query).await });
    let mut received = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
    upstream.recv_from(&mut received).await.unwrap();

    let second_query = build_dns_query_packet(0x7102, "second-full.example", DNS_QTYPE_A).unwrap();
    let (second_response, second_receiver) = tokio::sync::oneshot::channel();
    let second_admission = handle
        .payload_admission
        .try_acquire(second_query.len())
        .unwrap();
    handle
        .sender
        .send(UdpMultiplexRequest {
            ticket: Arc::new(AtomicU64::new(0)),
            payload: second_query,
            deadline: time::Instant::now() + attempt_timeout,
            _payload_admission: second_admission,
            response: second_response,
        })
        .await
        .unwrap();
    assert_eq!(handle.sender.capacity(), 0);
    let mut saturated = handle.clone();
    saturated.attempt_timeout = Duration::from_millis(10);
    let third_query = build_dns_query_packet(0x7103, "third-full.example", DNS_QTYPE_A).unwrap();
    let error = saturated.exchange_once(&third_query).await.unwrap_err();

    assert!(error.contains("queue wait timeout"), "{error}");
    assert_eq!(metrics.snapshot()["dnsUdpQueueWaitTimeouts"], 1);
    let report = executor
        .shutdown(time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE)
        .await;
    assert_eq!(report["status"], "pass");
    assert!(first.await.unwrap().is_err());
    assert!(second_receiver.await.unwrap().is_err());
}

#[tokio::test]
async fn udp_multiplex_caller_cancellation_releases_pending_without_waiting_for_timeout() {
    let (upstream, target) = test_udp_upstream().await;
    let mut runtime = ResidentDnsUdpRuntimeConfig::standalone();
    runtime.attempt_timeout = Duration::from_secs(5);
    let metrics = test_metrics();
    let handle = open_udp_multiplex_handle_with_config(target, 0, &runtime, Arc::clone(&metrics))
        .await
        .unwrap();
    let query = build_dns_query_packet(0x7201, "cancelled.example", DNS_QTYPE_A).unwrap();
    let exchange_handle = handle.clone();
    let exchange = tokio::spawn(async move { exchange_handle.exchange_once(&query).await });
    let mut received = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
    upstream.recv_from(&mut received).await.unwrap();
    assert_eq!(metrics.snapshot()["dnsUdpPendingCurrent"], 1);

    exchange.abort();
    assert!(exchange.await.unwrap_err().is_cancelled());
    time::timeout(Duration::from_millis(200), async {
        while metrics.snapshot()["dnsUdpPendingCurrent"] != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("cancelled DNS UDP request remained pending until its network timeout");
}

fn large_dns_response_for_query(query: &[u8]) -> Vec<u8> {
    const FIXTURE_PRIVATE_QTYPE: u16 = 65_280;
    single_answer(query, FIXTURE_PRIVATE_QTYPE, &[0x5a; 5000])
}

#[test]
fn indexed_cancel_ignores_reused_ids_and_overflow_only_releases_closed_receivers() {
    let mut allocator = DnsRequestIdAllocator::default();
    let mut pending = HashMap::new();
    let metrics = test_metrics();
    let mut add = |generation| {
        let id = allocator.allocate(4).unwrap();
        let (response, receiver) = tokio::sync::oneshot::channel();
        pending.insert(
            id,
            PendingUdpRequest {
                upstream_id: id,
                original_id: 1,
                generation,
                deadline: time::Instant::now() + test_attempt_timeout(),
                questions: PendingQuestions::Other(Vec::new()),
                response,
            },
        );
        metrics.dns_udp_pending_added();
        (id, receiver)
    };
    let (first, a) = add(2);
    let (next, b) = add(3);
    let (live, _c) = add(4);
    drop((a, b));
    let stale = (1u64 << 16) | u64::from(first);
    let current = (3u64 << 16) | u64::from(next);
    actor::cancel_abandoned_udp_requests(
        &[stale, current, current],
        &mut pending,
        &mut allocator,
        &metrics,
    );
    assert!(allocator.is_occupied(first));
    assert!(allocator.is_quarantined(next));
    assert_eq!(metrics.snapshot()["dnsUdpPendingCurrent"], 2);
    let queue = UdpCancellations {
        notify: tokio::sync::Notify::new(),
        queue: std::sync::Mutex::new(Vec::new()),
        limit: 1,
    };
    for _ in 0..32 {
        queue.push(stale);
    }
    let batch = queue.queue.lock().unwrap();
    assert_eq!(batch.len(), 2);
    actor::cancel_abandoned_udp_requests(&batch, &mut pending, &mut allocator, &metrics);
    assert!(allocator.is_quarantined(first));
    assert!(allocator.is_occupied(live));
    assert_eq!(metrics.snapshot()["dnsUdpPendingCurrent"], 1);
}

#[tokio::test]
async fn cancellation_behind_a_live_request_reopens_one_slot() {
    let (socket, target) = test_udp_upstream().await;
    let mut cfg = ResidentDnsUdpRuntimeConfig::standalone();
    cfg.inflight_window = 2;
    cfg.attempt_timeout = Duration::from_secs(5);
    let metrics = test_metrics();
    let handle = open_udp_multiplex_handle_with_config(target, 0, &cfg, Arc::clone(&metrics))
        .await
        .unwrap();
    let send = |id| {
        let h = handle.clone();
        let q = build_dns_query_packet(id, "cancel.example", DNS_QTYPE_A).unwrap();
        tokio::spawn(async move { h.exchange_once(&q).await })
    };
    time::timeout(Duration::from_secs(2), async {
        let mut buf = [0u8; 1024];
        let first = send(1);
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        let valid = a_response_for_query(&buf[..n], [192, 0, 2, 1]);
        let second = send(2);
        socket.recv_from(&mut buf).await.unwrap();
        second.abort();
        assert!(second.await.unwrap_err().is_cancelled());
        let third = send(3);
        let (n, _) = socket.recv_from(&mut buf).await.unwrap();
        let last = a_response_for_query(&buf[..n], [192, 0, 2, 3]);
        socket.send_to(&last, peer).await.unwrap();
        socket.send_to(&valid, peer).await.unwrap();
        assert_eq!(dns_packet_id(&first.await.unwrap().unwrap()).unwrap(), 1);
        assert_eq!(dns_packet_id(&third.await.unwrap().unwrap()).unwrap(), 3);
        assert_eq!(metrics.snapshot()["dnsUdpPendingCurrent"], 0);
    })
    .await
    .expect("indexed cancellation blocked behind the live head");
}

#[test]
fn pending_question_storage_boundary_preserves_wire_identity() {
    for size in [
        INLINE_NAME_BYTES - 1,
        INLINE_NAME_BYTES,
        INLINE_NAME_BYTES + 1,
        65,
    ] {
        let name = "a".repeat(size - 2);
        let query = build_dns_query_packet(25, &name, DNS_QTYPE_A).unwrap();
        let request = DnsPacketView::parse(&query).unwrap();
        let questions = pending_dns_questions(&request);
        assert_eq!(
            matches!(&questions, PendingQuestions::One { .. }),
            size <= INLINE_NAME_BYTES
        );
        let (response, _rx) = tokio::sync::oneshot::channel();
        let pending = PendingUdpRequest {
            upstream_id: 25,
            original_id: 42,
            generation: 1,
            deadline: time::Instant::now() + test_attempt_timeout(),
            questions,
            response,
        };
        let mut reply = a_response_for_query(&query, [192, 0, 2, 2]);
        let restored = validate_and_restore_udp_multiplex_response(&pending, &reply).unwrap();
        assert_eq!(restored[..2], 42u16.to_be_bytes());
        reply[13] = b'b';
        assert!(validate_and_restore_udp_multiplex_response(&pending, &reply).is_err());
    }
}

#[tokio::test]
async fn direct_udp_expands_on_id_pressure_and_never_retries_an_exhausted_set() {
    let (upstream, target) = test_udp_upstream().await;
    let mut cache = ResidentDnsForwarderCache::default();
    cache.udp_runtime.direct_shards = 2;
    cache.udp_runtime.attempts = 3;
    let forwarder = cache.asis_udp_forwarder(target, 0).unwrap();
    let first = forwarder.handle(0).await.unwrap();
    first.remaining_ids.store(1, Ordering::Relaxed);
    let server = tokio::spawn(async move {
        let mut packet = [0; 512];
        let (len, peer) = upstream.recv_from(&mut packet).await.unwrap();
        let wire = a_response_for_query(&packet[..len], [192, 0, 2, 10]);
        upstream.send_to(&wire, peer).await.unwrap();
        upstream
    });
    let query = build_dns_query_packet(1234, "id-pressure.example", DNS_QTYPE_A).unwrap();
    let context = || ProxyDnsRequestContext::from_timeout(Duration::from_secs(1));
    assert!(forwarder.exchange(&query, context()).await.is_ok());
    let upstream = server.await.unwrap();
    assert_eq!(first.remaining_ids(), 1);
    assert!(forwarder.shards[1].opened.load(Ordering::Acquire));
    let second = forwarder.handle(1).await.unwrap();
    first.remaining_ids.store(0, Ordering::Relaxed);
    second.remaining_ids.store(0, Ordering::Relaxed);
    assert!(matches!(
        forwarder.exchange(&query, context()).await,
        Err(ResidentDnsTransportError::UdpIdExhausted)
    ));
    let stats = cache.metrics.snapshot();
    assert_eq!(stats["dnsUdpIdExhausted"], 1);
    assert_eq!(stats["dnsUdpRetries"], 0);
    assert!(upstream.try_recv_from(&mut [0; 512]).is_err());
    assert!(
        forwarder
            .shards
            .iter()
            .all(|s| s.inflight.load(Ordering::Acquire) == 0)
    );
    let deadline = time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE;
    assert_eq!(
        cache.udp_executor.shutdown(deadline).await["status"],
        "pass"
    );
}

#[tokio::test]
async fn idle_shard_keeps_its_source_port_until_the_last_quarantine_expires() {
    let (upstream, target) = test_udp_upstream().await;
    let mut runtime = ResidentDnsUdpRuntimeConfig::standalone();
    runtime.actor_idle_timeout = Some(Duration::from_millis(10));
    runtime.attempt_timeout = Duration::from_millis(200);
    let socket = open_connected_dns_udp_socket(target, 0, runtime.socket_buffer_bytes)
        .await
        .unwrap();
    let local = socket.local_addr().unwrap();
    let actor = start_udp_multiplex_actor(target, socket, &runtime, test_metrics());
    let query = build_dns_query_packet(42, "drain.example", DNS_QTYPE_A).unwrap();
    let handle = actor.handle.clone();
    let task = tokio::spawn(async move {
        handle
            .exchange_once_until(&query, time::Instant::now() + Duration::from_secs(1))
            .await
    });
    let mut packet = [0; 512];
    let (len, peer) = time::timeout(Duration::from_secs(1), upstream.recv_from(&mut packet))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer, local);
    // The idle timer expires while a real datagram is outstanding.
    time::sleep(Duration::from_millis(30)).await;
    assert!(!actor.handle.is_closed());
    let sent = time::Instant::now();
    upstream
        .send_to(&a_response_for_query(&packet[..len], [192, 0, 2, 9]), peer)
        .await
        .unwrap();
    task.await.unwrap().unwrap();
    time::sleep(Duration::from_millis(40)).await;
    assert_eq!(
        std::net::UdpSocket::bind(local).unwrap_err().kind(),
        std::io::ErrorKind::AddrInUse
    );
    assert!(
        !time::timeout(Duration::from_secs(1), actor.task)
            .await
            .unwrap()
            .unwrap()
    );
    assert!(sent.elapsed() >= runtime.attempt_timeout);
    assert!(actor.handle.is_closed());
    assert!(std::net::UdpSocket::bind(local).is_ok());
}

#[tokio::test]
async fn an_upstream_timeout_survives_exhaustion_on_retry() {
    let (_upstream, target) = test_udp_upstream().await;
    let mut cache = ResidentDnsForwarderCache::default();
    cache.udp_runtime.direct_shards = 1;
    cache.udp_runtime.attempts = 2;
    let forwarder = cache.asis_udp_forwarder(target, 0).unwrap();
    let mut handle = forwarder.handle(0).await.unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    handle.sender = tx;
    *forwarder.shards[0].handle.lock().await = Some(handle.clone());
    let query = build_dns_query_packet(42, "retry.example", DNS_QTYPE_A).unwrap();
    let ctx = ProxyDnsRequestContext::from_timeout(Duration::from_secs(1));
    let (result, ()) = tokio::join!(forwarder.exchange(&query, ctx), async {
        let req = rx.recv().await.unwrap();
        handle.remaining_ids.store(0, Ordering::Relaxed);
        req.response
            .send(Err(ResidentDnsTransportError::response_timeout("sent")))
            .unwrap();
    });
    let error = result.unwrap_err();
    assert!(matches!(
        error,
        ResidentDnsTransportError::ResponseTimeout(_)
    ));
    assert!(error.to_string().contains("after 1 attempt:"));
    assert_eq!(cache.metrics.snapshot()["dnsUdpRetries"], 0);
    assert!(rx.try_recv().is_err());
    assert_eq!(
        cache
            .udp_executor
            .shutdown(time::Instant::now() + RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE)
            .await["status"],
        "pass"
    );
}
