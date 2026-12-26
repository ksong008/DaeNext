use super::*;
use tokio::sync::mpsc;

const IDLE: Duration = Duration::from_millis(200);

pub(super) fn packet(peer: SocketAddr, target: SocketAddr) -> UdpOriginalDstPacket {
    let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender
        .send_to(b"subscribe", receiver.local_addr().unwrap())
        .unwrap();
    let mut packet = dae_datapath::udp_io::recv_udp_with_original_dst(&receiver, 2048).unwrap();
    packet.peer = peer;
    packet.original_dst = Some(target);
    packet
}

pub(super) fn context(
    metrics: Arc<ResidentDataplaneMetrics>,
    reply: UdpReplyHandle,
) -> Arc<UdpSessionSharedContext> {
    Arc::new(UdpSessionSharedContext {
        event_file: PathBuf::from("/dev/null"),
        event_lock: Arc::new(Mutex::new(())),
        metrics,
        udp_reply: reply,
        active_sessions: Arc::new(AtomicUsize::new(0)),
        hysteria2_owner_registry: None,
        tuic_owner_registry: None,
        juicity_owner_registry: None,
        anytls_owner_registry: None,
        session_idle_timeout: IDLE,
        proxy_session_idle_timeout: IDLE,
        response_buffer_idle_timeout: Duration::from_millis(60),
        outbound_send_batch_limit: 8,
        actor_stop: ResidentStopSignal::shared(),
    })
}

#[tokio::test]
async fn direct_and_proxy_collectors_obey_profile_and_scalar_limits() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (reply, _packets, reply_task) = super::reply::test_reply_handle(Arc::clone(&metrics));
    let mut context = context(metrics, reply);
    for (profile, limit) in [
        (ResidentRuntimeProfile::LowMemory, 8),
        (ResidentRuntimeProfile::Balanced, 16),
        (ResidentRuntimeProfile::HighPerformance, 32),
    ] {
        Arc::get_mut(&mut context)
            .unwrap()
            .outbound_send_batch_limit = profile.udp_syscall_batch_limit();
        let expected = if cfg!(feature = "test-scalar-udp-send") {
            1
        } else {
            limit
        };
        let (sender, mut receiver) = mpsc::channel(64);
        let single = context.collect_outbound_batch(0, &mut receiver);
        assert!(!single.spilled());
        assert_eq!(single.as_slice(), &[0]);
        for packet in 1..64 {
            sender.try_send(packet).unwrap();
        }
        let batch = context.collect_outbound_batch(0, &mut receiver);
        assert_eq!(
            batch.as_slice(),
            (0..expected).collect::<Vec<_>>().as_slice()
        );
        assert_eq!(receiver.try_recv().unwrap(), expected);
    }
    reply_task.abort();
}

fn proxy(upstream: SocketAddr) -> ResidentProxyBinding {
    let mut plan =
        super::chain_execution_tests::proxy_plan(ResidentProxyProtocolPlan::ShadowsocksAeadTcp {
            cipher: "aes-128-gcm".to_owned(),
            password: "test-password".to_owned(),
            salt_len: 16,
        });
    plan.protocol = "shadowsocks";
    plan.server_host = upstream.ip().to_string();
    plan.server_port = upstream.port();
    super::chain_execution_tests::proxy_binding(&plan)
}

fn response(target: SocketAddr, payload: &[u8], sequence: u8) -> Vec<u8> {
    encode_udp_packet(
        "aes-128-gcm",
        "test-password",
        &[sequence; 16],
        &target.to_string(),
        payload,
    )
    .unwrap()
}

async fn downstream_keeps_session_alive(proxy_mode: bool, payload: &[u8], accepted: bool) {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (reply, mut packets, reply_task) = super::reply::test_reply_handle(Arc::clone(&metrics));
    let context = context(Arc::clone(&metrics), reply);
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    let peer = "127.0.0.1:32123".parse().unwrap();
    let availability_reports = Arc::new(AtomicUsize::new(0));
    // Keep the channel sender alive so only the idle deadline ends the actor.
    let (actor, _proxy_sender, _direct_sender) = if proxy_mode {
        let binding = proxy(target);
        let key = UdpSessionKey::new(&binding, peer, target);
        let (sender, receiver) = mpsc::channel(1);
        let (cleanup, _rx) = mpsc::channel(1);
        let reports = Arc::clone(&availability_reports);
        let upstream = Arc::new(UdpSessionUpstream {
            proxy: binding,
            availability: Some((
                dae_outbound_core::NetworkType::DATA_UDP4,
                ResidentDataUdpAvailabilityHandle::new(move |network, _| {
                    assert_eq!(network, dae_outbound_core::NetworkType::DATA_UDP4);
                    reports.fetch_add(1, Ordering::Relaxed);
                }),
            )),
            force_proxy_packet: true,
        });
        let actor =
            spawn_udp_session_actor(key, upstream, 1, Arc::clone(&context), receiver, cleanup);
        sender
            .send(ManagedUdpPacket {
                work: None,
                payload: packet(peer, target).payload,
                dscp: 0,
            })
            .await
            .unwrap_or_else(|_| panic!("proxy enqueue"));
        (actor, Some(sender), None)
    } else {
        let key = UdpDirectSessionKey::new(peer, target, 0);
        let (sender, receiver) = mpsc::channel(1);
        let (cleanup, _rx) = mpsc::channel(1);
        let actor = spawn_udp_direct_session_actor(key, 1, Arc::clone(&context), receiver, cleanup);
        sender
            .send(ManagedDirectUdpPacket {
                work: None,
                payload: packet(peer, target).payload,
                dscp: 0,
            })
            .await
            .unwrap_or_else(|_| panic!("direct enqueue"));
        (actor, None, Some(sender))
    };
    let mut buf = [0; 2048];
    let (_, session_addr) = time::timeout(Duration::from_secs(1), upstream.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    if proxy_mode {
        time::timeout(Duration::from_secs(1), async {
            while metrics.snapshot()["udpProxyUploadCompleted"] != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(availability_reports.load(Ordering::Relaxed), 0);
    }
    let invalid_sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for sequence in 0..8 {
        time::sleep(Duration::from_millis(50)).await;
        if accepted {
            assert!(!actor.is_finished(), "downstream-only session expired");
        }
        let wire = if proxy_mode {
            response(
                if accepted {
                    target
                } else {
                    "127.0.0.1:1".parse().unwrap()
                },
                payload,
                sequence,
            )
        } else {
            payload.to_vec()
        };
        let sender = if !accepted && !proxy_mode {
            &invalid_sender
        } else {
            &upstream
        };
        sender.send_to(&wire, session_addr).await.unwrap();
        if !accepted {
            assert!(
                time::timeout(Duration::from_millis(10), packets.recv())
                    .await
                    .is_err()
            );
            continue;
        }
        let delivered = time::timeout(Duration::from_millis(100), packets.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(delivered, payload);
    }
    time::timeout(Duration::from_secs(1), actor)
        .await
        .expect("idle session did not expire")
        .unwrap();
    assert_eq!(
        availability_reports.load(Ordering::Relaxed),
        if proxy_mode && accepted { 8 } else { 0 }
    );
    assert_eq!(
        metrics.traffic_counters().download_total,
        if accepted {
            8 * payload.len() as u64
        } else {
            0
        }
    );
    if accepted {
        assert_eq!(metrics.traffic_counters().packet_total, 8);
    } else {
        assert!(metrics.traffic_counters().packet_total > 0);
    }
    assert_eq!(metrics.traffic_counters().active_udp_sessions, 0);
    assert_eq!(metrics.traffic_counters().queue_depth, 0);
    reply_task.abort();
    let _ = reply_task.await;
}

#[tokio::test]
async fn direct_and_proxy_downstream_renew_idle_including_empty_datagrams() {
    for proxy_mode in [false, true] {
        for payload in [b"stream".as_slice(), b"".as_slice()] {
            downstream_keeps_session_alive(proxy_mode, payload, true).await;
        }
    }
}

#[tokio::test]
async fn direct_udp_idle_retirement_sends_a_packet_reserved_before_close() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (reply, _packets, reply_task) = super::reply::test_reply_handle(Arc::clone(&metrics));
    let context = context(Arc::clone(&metrics), reply);
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    let peer = "127.0.0.1:32123".parse().unwrap();
    let (sender, receiver) = mpsc::channel(1);
    let (cleanup, _rx) = mpsc::channel(1);
    let permit = sender.try_reserve().unwrap();
    let actor = spawn_udp_direct_session_actor(
        UdpDirectSessionKey::new(peer, target, 0),
        1,
        context,
        receiver,
        cleanup,
    );

    time::timeout(Duration::from_secs(2), sender.closed())
        .await
        .unwrap();
    permit.send(ManagedDirectUdpPacket {
        work: None,
        payload: packet(peer, target).payload,
        dscp: 0,
    });
    let mut payload = [0; 64];
    let size = time::timeout(Duration::from_secs(2), upstream.recv(&mut payload))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&payload[..size], b"subscribe");
    time::timeout(Duration::from_secs(2), actor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(metrics.snapshot()["udpSessionQueuedDropped"], 0);
    reply_task.abort();
}

#[tokio::test]
async fn direct_and_proxy_rejected_downstream_does_not_keep_actor_alive() {
    for proxy_mode in [false, true] {
        downstream_keeps_session_alive(proxy_mode, b"rejected", false).await;
    }
}

#[tokio::test]
async fn rejected_proxy_responses_and_pending_results_do_not_renew_session() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (reply, _packets, task) = super::reply::test_reply_handle(Arc::clone(&metrics));
    let binding = proxy("127.0.0.1:9876".parse().unwrap());
    let target = "127.0.0.1:9877".parse().unwrap();
    let initial = time::Instant::now() - Duration::from_secs(1);
    let mut last_activity = initial;
    for result in [
        UdpExchangeResult::pending_response("test"),
        UdpExchangeResult::new(vec![], "test")
            .with_decoded_response_identity(Some("127.0.0.1:9878".parse().unwrap()), None),
    ] {
        let validated = record_udp_session_response_result(
            &binding,
            target,
            target,
            std::path::Path::new("/dev/null"),
            &Mutex::new(()),
            &metrics,
            &reply,
            &UdpSessionKey::new(&binding, target, target),
            Ok((ResidentEventKind::UdpPacketFinished, result)),
            &mut last_activity,
        );
        assert!(!validated);
        assert_eq!(last_activity, initial);
    }
    assert_eq!(metrics.traffic_counters().queue_depth, 0);
    task.abort();
    let _ = task.await;
}

#[tokio::test]
async fn proxy_buffer_idle_deadline_slides_and_reallocation_waits_for_data() {
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    let binding = proxy(target);
    let mut executor = UdpSessionExecutor::new_proxy_packet(&binding);
    executor
        .execute_proxy_packet(&binding, target, b"request")
        .await
        .unwrap();
    let mut buf = [0; 2048];
    let (_, session) = upstream.recv_from(&mut buf).await.unwrap();
    let timeout = Duration::from_millis(60);
    let initial = executor.response_buffer_reclaim_deadline(timeout).unwrap();
    time::sleep(Duration::from_millis(20)).await;
    upstream
        .send_to(&response(target, b"activity", 1), session)
        .await
        .unwrap();
    executor.wait_response().await.unwrap();
    let renewed = executor.response_buffer_reclaim_deadline(timeout).unwrap();
    assert!(renewed > initial);
    assert!(!executor.reclaim_response_buffer_if_idle(initial, timeout));
    assert!(executor.reclaim_response_buffer_if_idle(renewed, timeout));
    assert!(!executor.has_response_buffer());
    assert!(
        time::timeout(Duration::from_millis(20), executor.wait_response())
            .await
            .is_err()
    );
    assert!(!executor.has_response_buffer());
    let payload = vec![7; 60 * 1024];
    upstream
        .send_to(&response(target, &payload, 2), session)
        .await
        .unwrap();
    let (_, received) = executor.wait_response().await.unwrap().unwrap();
    assert_eq!(received.payload_for_test(), payload);
}

#[tokio::test]
async fn direct_shard_skips_the_queue_after_open_and_isolates_a_stalled_neighbor() {
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let (reply, mut packets, reply_task) = super::reply::test_reply_handle(metrics.clone());
    let context = context(metrics.clone(), reply);
    let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let target = upstream.local_addr().unwrap();
    let peer = "127.0.0.1:33331".parse().unwrap();
    let key = UdpDirectSessionKey::new(peer, target, 0);
    let (mut flow, driver) = UdpDirectFlow::new(key.clone(), context.clone(), 2);
    let (mut stalled, stalled_driver) = UdpDirectFlow::new(key, context.clone(), 1);
    let make = |value: u8| {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .send_to(&[value], receiver.local_addr().unwrap())
            .unwrap();
        ManagedUdpPacket {
            work: None,
            dscp: 0,
            payload: dae_datapath::udp_io::recv_udp_with_original_dst(&receiver, 2048)
                .unwrap()
                .payload,
        }
    };
    // A driver that has not been polled cannot release its first queue slot.
    assert!(stalled.try_send(make(11)).is_ok());
    assert!(matches!(
        stalled.try_send(make(12)),
        Err(mpsc::error::TrySendError::Full(_))
    ));
    assert!(flow.try_send(make(1)).is_ok());
    assert!(flow.try_send(make(2)).is_ok());
    let mut driver = std::pin::pin!(driver);
    let mut buf = [0; 16];
    let mut address = None;
    for expected in 1..=2 {
        let (n, addr) = tokio::select! {
            _ = &mut driver => panic!("premature exit"),
            result = time::timeout(Duration::from_secs(1), upstream.recv_from(&mut buf)) => result.unwrap().unwrap()
        };
        assert_eq!(&buf[..n], &[expected]);
        assert_eq!(*address.get_or_insert(addr), addr);
    }
    // The driver stays unpolled here. This datagram must use the open socket.
    assert!(flow.try_send(make(3)).is_ok());
    let (n, addr) = time::timeout(Duration::from_millis(100), upstream.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..n], &[3]);
    assert_eq!(address, Some(addr));
    upstream.send_to(b"reply", addr).await.unwrap();
    tokio::select! {
        _ = &mut driver => panic!("direct flow failed"),
        data = time::timeout(Duration::from_secs(1),packets.recv()) => assert_eq!(data.unwrap().unwrap(),b"reply"),
    }
    assert_eq!(metrics.traffic_counters().upload_total, 3);
    drop(stalled_driver);
    assert!(matches!(
        stalled.try_send(make(13)),
        Err(mpsc::error::TrySendError::Closed(_))
    ));
    time::timeout(Duration::from_secs(1), &mut driver)
        .await
        .unwrap();
    assert!(matches!(
        flow.try_send(make(4)),
        Err(mpsc::error::TrySendError::Closed(_))
    ));
    assert_eq!(metrics.traffic_counters().active_udp_sessions, 0);
    reply_task.abort();
    let _ = reply_task.await;
}
