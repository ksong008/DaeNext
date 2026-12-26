use super::*;

#[tokio::test]
async fn reply_socket_cache_evicts_idle_entries_without_capacity_pressure() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let socket = Arc::new(tokio::net::UdpSocket::from_std(socket).unwrap());
    let original_dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let mut cache = UdpReplySocketCache::new(4);
    cache.insert(original_dst, socket);
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache.evict_idle(time::Instant::now(), Duration::from_secs(30)),
        0
    );
    assert_eq!(
        cache.evict_idle(
            time::Instant::now() + Duration::from_secs(31),
            Duration::from_secs(30),
        ),
        1
    );
    assert_eq!(cache.len(), 0);
}

#[cfg(not(feature = "test-scalar-udp-send"))]
#[tokio::test]
async fn reply_batch_sends_ready_datagrams_in_one_syscall() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.set_nonblocking(true).unwrap();
    let sender = Arc::new(tokio::net::UdpSocket::from_std(sender).unwrap());
    let original_dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let mut cache = UdpReplySocketCache::new(4);
    cache.insert(original_dst, sender);
    let admission = ResidentUdpPayloadAdmission::new(1, 1024);
    let requests = [b"first".to_vec(), b"second".to_vec()]
        .into_iter()
        .map(|payload| UdpReplyRequest {
            work: ResidentUdpWorkGuard::new(
                Arc::new(ResidentDataplaneMetrics::default()),
                ResidentUdpWorkStage::Reply,
            ),
            original_dst,
            peer,
            _payload_admission: admission.try_acquire(payload.len()).unwrap(),
            payload,
            deadline: time::Instant::now() + Duration::from_secs(1),
            response: None,
            download_bytes_on_success: 0,
        })
        .collect::<Vec<_>>();
    let metrics = ResidentDataplaneMetrics::default();

    let mut results = Vec::new();
    send_udp_reply_batch(&mut cache, &metrics, &requests, &mut results).await;
    assert!(results.into_iter().all(|result| result.is_ok()));
    let mut received = Vec::new();
    for _ in 0..2 {
        let mut buf = [0_u8; 16];
        let read = receiver.recv(&mut buf).await.unwrap();
        received.push(buf[..read].to_vec());
    }
    assert_eq!(received, vec![b"first".to_vec(), b"second".to_vec()]);
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["udpReplySyscalls"], 1);
    assert_eq!(snapshot["udpReplyDatagrams"], 2);
    assert_eq!(snapshot["udpReplyBatches"], 1);
    assert_eq!(snapshot["udpReplyBatchMax"], 2);
}

#[tokio::test]
async fn expired_reply_does_not_discard_a_ready_datagram_from_the_same_socket() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    sender.set_nonblocking(true).unwrap();
    let sender = Arc::new(tokio::net::UdpSocket::from_std(sender).unwrap());
    let original_dst: SocketAddr = "127.0.0.1:53".parse().unwrap();
    let mut cache = UdpReplySocketCache::new(4);
    cache.insert(original_dst, sender);
    let admission = ResidentUdpPayloadAdmission::new(2, 1024);
    let now = time::Instant::now();
    let requests = vec![
        UdpReplyRequest {
            work: ResidentUdpWorkGuard::new(
                Arc::new(ResidentDataplaneMetrics::default()),
                ResidentUdpWorkStage::Reply,
            ),
            original_dst,
            peer,
            _payload_admission: admission.try_acquire(7).unwrap(),
            payload: b"expired".to_vec(),
            deadline: now - Duration::from_millis(1),
            response: None,
            download_bytes_on_success: 0,
        },
        UdpReplyRequest {
            work: ResidentUdpWorkGuard::new(
                Arc::new(ResidentDataplaneMetrics::default()),
                ResidentUdpWorkStage::Reply,
            ),
            original_dst,
            peer,
            _payload_admission: admission.try_acquire(5).unwrap(),
            payload: b"ready".to_vec(),
            deadline: now + Duration::from_secs(1),
            response: None,
            download_bytes_on_success: 0,
        },
    ];
    let metrics = ResidentDataplaneMetrics::default();

    let mut results = Vec::new();
    send_udp_reply_batch(&mut cache, &metrics, &requests, &mut results).await;
    assert!(matches!(results[0], Err(UdpReplyError::ResponseTimedOut)));
    assert!(results[1].is_ok());
    let mut received = [0_u8; 16];
    let read = receiver.recv(&mut received).await.unwrap();
    assert_eq!(&received[..read], b"ready");
}

#[tokio::test]
async fn immediate_reply_requires_a_drained_lane_and_a_live_cache_entry() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    let sender = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
    sender.writable().await.unwrap();
    let dst = sender.local_addr().unwrap();
    let mut cache = UdpReplySocketCache::new(1);
    cache.insert(dst, sender);
    let (tx, mut rx) = mpsc::channel(4);
    let lane = Arc::<Immediate>::default();
    let metrics = Arc::<ResidentDataplaneMetrics>::default();
    let handle = UdpReplyHandle {
        lanes: Arc::new(vec![ReplyLane {
            sender: tx,
            immediate: lane.clone(),
        }]),
        closing: Arc::new(AtomicBool::new(false)),
        payload_admission: ResidentUdpPayloadAdmission::new(1, 1024),
        metrics: metrics.clone(),
    };
    handle.try_send_detached(dst, peer, vec![1], true).unwrap();
    lane.publish(&rx, &mut cache, dst);
    handle.try_send_detached(dst, peer, vec![2], true).unwrap();
    assert_eq!(rx.try_recv().unwrap().payload, [1]);
    assert_eq!(rx.try_recv().unwrap().payload, [2]);
    lane.publish(&rx, &mut cache, dst);
    handle.try_send_detached(dst, peer, vec![3], true).unwrap();
    assert!(rx.is_empty());
    let mut bytes = [0u8; 2];
    let result = time::timeout(Duration::from_secs(1), receiver.recv_from(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, (1, dst));
    assert_eq!(bytes[0], 3);
    assert_eq!(metrics.snapshot()["udpReplySent"], 1);
    assert_eq!(metrics.snapshot()["udpReplyQueued"], 2);
    cache.remove(dst);
    handle.try_send_detached(dst, peer, vec![4], true).unwrap();
    assert_eq!(rx.try_recv().unwrap().payload, [4]);
    drop(rx);
    assert!(matches!(
        handle.try_send_detached(dst, peer, vec![5], true),
        Err(UdpReplyError::DispatcherClosed)
    ));
}

#[tokio::test]
async fn interleaved_destinations_preserve_order_deadlines_and_result_indices() {
    let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let peer = receiver.local_addr().unwrap();
    let mut cache = UdpReplySocketCache::new(2);
    let mut targets = Vec::new();
    for _ in 0..2 {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = socket.local_addr().unwrap();
        targets.push(dst);
        cache.insert(dst, Arc::new(socket));
    }
    let metrics = Arc::new(ResidentDataplaneMetrics::default());
    let admission = ResidentUdpPayloadAdmission::new(32, 1024);
    let mut results = vec![Ok(())];
    for size in [32, 3] {
        let now = time::Instant::now();
        let requests = (0..size)
            .map(|i| UdpReplyRequest {
                work: ResidentUdpWorkGuard::new(Arc::clone(&metrics), ResidentUdpWorkStage::Reply),
                original_dst: targets[i % 2],
                peer,
                _payload_admission: admission.try_acquire(1).unwrap(),
                payload: vec![i as u8],
                deadline: if i == 3 {
                    now
                } else {
                    now + Duration::from_secs(2)
                },
                response: None,
                download_bytes_on_success: 0,
            })
            .collect::<Vec<_>>();
        send_udp_reply_batch(&mut cache, &metrics, &requests, &mut results).await;
        assert_eq!(results.len(), size);
        for (i, result) in results.iter().enumerate() {
            if i == 3 {
                assert!(matches!(result, Err(UdpReplyError::ResponseTimedOut)));
            } else {
                assert!(result.is_ok());
            }
        }
        let mut received = [Vec::new(), Vec::new()];
        for _ in results.iter().filter(|r| r.is_ok()) {
            let mut buf = [0; 2];
            let (n, source) = time::timeout(Duration::from_secs(1), receiver.recv_from(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(n, 1);
            received[targets.iter().position(|s| *s == source).unwrap()].push(buf[0]);
        }
        for (index, group) in received.iter().enumerate() {
            assert_eq!(
                *group,
                (index..size)
                    .step_by(2)
                    .filter(|i| *i != 3)
                    .map(|i| i as u8)
                    .collect::<Vec<_>>()
            );
        }
        assert_eq!(
            receiver.try_recv(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
