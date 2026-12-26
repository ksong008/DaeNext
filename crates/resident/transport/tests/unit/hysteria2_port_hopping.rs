use super::*;

async fn wait_for_metric(
    metrics: &Hysteria2PortHoppingMetrics,
    field: &str,
    expected_minimum: u64,
) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if metrics.snapshot()[field].as_u64().unwrap_or_default() >= expected_minimum {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("port-hopping metric reached expected value");
}

async fn receive_one(socket: &Arc<dyn quinn::AsyncUdpSocket>) -> (Vec<u8>, SocketAddr) {
    let mut storage = vec![0_u8; 2_048];
    let (count, len, addr) = tokio::time::timeout(Duration::from_secs(1), async {
        poll_fn(|context| {
            let mut buffers = [IoSliceMut::new(&mut storage)];
            let mut metadata = [quinn_udp::RecvMeta::default()];
            match socket.poll_recv(context, &mut buffers, &mut metadata) {
                Poll::Ready(Ok(count)) => Poll::Ready((count, metadata[0].len, metadata[0].addr)),
                Poll::Ready(Err(error)) => panic!("receive port-hopping datagram: {error}"),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    })
    .await
    .expect("receive port-hopping datagram before timeout");
    assert_eq!(count, 1);
    storage.truncate(len);
    (storage, addr)
}

#[tokio::test]
async fn hopping_keeps_current_and_previous_sockets_without_retaining_the_task() {
    let first_remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second_remote = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first_remote_addr = first_remote.local_addr().unwrap();
    let metrics = Arc::new(Hysteria2PortHoppingMetrics::default());
    let config = Hysteria2PortHoppingRuntimeConfig::new(
        vec![first_remote_addr.ip()],
        Arc::new(vec![
            first_remote_addr.port(),
            second_remote.local_addr().unwrap().port(),
        ]),
        Duration::from_millis(20),
        0,
        3,
        Arc::clone(&metrics),
    )
    .unwrap();
    let runtime = Hysteria2PortHoppingRuntime::new(
        quinn::default_runtime().unwrap(),
        config,
        first_remote_addr,
    );
    let initial = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let socket = quinn::Runtime::wrap_udp_socket(&runtime, initial).unwrap();
    let initial_local = socket.local_addr().unwrap();

    wait_for_metric(&metrics, "cumulativeSuccesses", 1).await;
    let current_local = socket.local_addr().unwrap();
    assert_ne!(initial_local, current_local);
    first_remote
        .send_to(b"previous", initial_local)
        .await
        .unwrap();
    first_remote
        .send_to(b"current", current_local)
        .await
        .unwrap();

    let first = receive_one(&socket).await;
    let second = receive_one(&socket).await;
    let mut payloads = [first.0, second.0];
    payloads.sort();
    assert_eq!(payloads, [b"current".to_vec(), b"previous".to_vec()]);
    assert_eq!(first.1, first_remote_addr);
    assert_eq!(second.1, first_remote_addr);

    wait_for_metric(&metrics, "cumulativeSuccesses", 2).await;
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["activeSockets"], 2);
    assert_eq!(snapshot["highWaterSockets"], 3);
    assert_eq!(snapshot["highWaterTransitions"], 1);

    drop(socket);
    tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if metrics.snapshot()["activeSockets"] == 0 {
                return;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("port-hopping sockets released after owner drop");
}

#[tokio::test]
async fn sustained_current_and_previous_receive_paths_are_polled_fairly() {
    const PACKETS_PER_PATH: usize = 32;

    let sender = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let logical_remote = sender.local_addr().unwrap();
    let runtime = quinn::default_runtime().unwrap();
    let current = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let previous = runtime
        .wrap_udp_socket(std::net::UdpSocket::bind("127.0.0.1:0").unwrap())
        .unwrap();
    let current_local = current.local_addr().unwrap();
    let previous_local = previous.local_addr().unwrap();
    let metrics = Arc::new(Hysteria2PortHoppingMetrics::default());
    metrics.socket_opened();
    metrics.socket_opened();
    let state = Arc::new(Hysteria2PortHoppingState {
        runtime,
        addresses: Arc::new(vec![logical_remote.ip()]),
        ports: Arc::new(vec![logical_remote.port()]),
        interval: Duration::from_secs(30),
        mark: 0,
        transition_socket_limit: 3,
        bind: "127.0.0.1:0".parse().unwrap(),
        logical_remote,
        metrics: Arc::clone(&metrics),
        paths: std::sync::RwLock::new(Hysteria2PortHoppingPaths {
            current,
            previous: Some(previous),
            destination: logical_remote,
            generation: 2,
        }),
    });
    let socket: Arc<dyn quinn::AsyncUdpSocket> = Arc::new(Hysteria2PortHoppingUdpSocket {
        state,
        poll_previous_first: AtomicBool::new(false),
    });

    for sequence in 0..PACKETS_PER_PATH {
        sender
            .send_to(format!("c{sequence:02}").as_bytes(), current_local)
            .await
            .unwrap();
        sender
            .send_to(format!("p{sequence:02}").as_bytes(), previous_local)
            .await
            .unwrap();
    }

    let mut path_order = Vec::with_capacity(PACKETS_PER_PATH * 2);
    for _ in 0..PACKETS_PER_PATH * 2 {
        let (payload, source) = receive_one(&socket).await;
        assert_eq!(source, logical_remote);
        path_order.push(payload[0]);
    }
    assert!(
        path_order.windows(2).all(|pair| pair[0] != pair[1]),
        "current and previous receive paths must alternate while both remain readable"
    );
    assert_eq!(
        path_order.iter().filter(|path| **path == b'c').count(),
        PACKETS_PER_PATH
    );
    assert_eq!(
        path_order.iter().filter(|path| **path == b'p').count(),
        PACKETS_PER_PATH
    );

    drop(socket);
    assert_eq!(metrics.snapshot()["activeSockets"], 0);
}

#[tokio::test]
async fn failed_hop_preserves_the_last_working_socket() {
    let runtime = quinn::default_runtime().unwrap();
    let initial = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let current = runtime.wrap_udp_socket(initial).unwrap();
    let current_local = current.local_addr().unwrap();
    let metrics = Arc::new(Hysteria2PortHoppingMetrics::default());
    metrics.socket_opened();
    let state = Hysteria2PortHoppingState {
        runtime,
        addresses: Arc::new(vec!["127.0.0.1".parse().unwrap()]),
        ports: Arc::new(vec![443]),
        interval: Duration::from_secs(30),
        mark: 0,
        transition_socket_limit: 3,
        bind: "192.0.2.1:0".parse().unwrap(),
        logical_remote: "127.0.0.1:443".parse().unwrap(),
        metrics: Arc::clone(&metrics),
        paths: std::sync::RwLock::new(Hysteria2PortHoppingPaths {
            current,
            previous: None,
            destination: "127.0.0.1:443".parse().unwrap(),
            generation: 1,
        }),
    };

    state.hop();
    assert_eq!(
        state
            .paths
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .current
            .local_addr()
            .unwrap(),
        current_local
    );
    let snapshot = metrics.snapshot();
    assert_eq!(snapshot["cumulativeSuccesses"], 0);
    assert_eq!(snapshot["cumulativeFailures"], 1);
    assert_eq!(snapshot["activeSockets"], 1);
    drop(state);
    assert_eq!(metrics.snapshot()["activeSockets"], 0);
}
