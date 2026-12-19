use super::*;

#[test]
fn h2_carrier_source_keeps_physical_construction_inside_the_owner() {
    let owner = include_str!("../h2_carrier_owner.rs");
    let grpc = include_str!("../grpc_common/open_stream.rs");
    let body = include_str!("../h2_stream.rs");
    let production = owner
        .split_once("#[cfg(test)]\nmod tests")
        .map_or(owner, |(production, _)| production);
    let grpc_production = grpc
        .split_once("pub async fn open_grpc_h2_stream_on_io")
        .map_or(grpc, |(production, _)| production);
    assert!(production.contains("h2_builder.handshake(client)"));
    assert!(!grpc_production.contains("h2::client::handshake(client)"));
    assert!(!body.contains("h2::client::handshake(client)"));
}

#[test]
fn pending_open_admission_is_bounded_and_releases_on_cancellation() {
    let admission = Arc::new(tokio::sync::Semaphore::new(2));
    let metrics = Arc::new(H2CarrierMetrics::default());
    let first = try_acquire_h2_pending_open(&admission, &metrics, "first").unwrap();
    let second = try_acquire_h2_pending_open(&admission, &metrics, "second").unwrap();

    let error = match try_acquire_h2_pending_open(&admission, &metrics, "third") {
        Ok(_) => panic!("pending-open admission exceeded its configured capacity"),
        Err(error) => error,
    };
    assert!(error.contains("pending-open capacity is full"));
    assert_eq!(metrics.active_pending_opens.load(Ordering::Relaxed), 2);
    assert_eq!(metrics.high_water_pending_opens.load(Ordering::Relaxed), 2);
    assert_eq!(
        metrics
            .pending_open_limit_rejections
            .load(Ordering::Relaxed),
        1
    );

    drop(first);
    assert_eq!(metrics.active_pending_opens.load(Ordering::Relaxed), 1);
    let replacement = try_acquire_h2_pending_open(&admission, &metrics, "replacement").unwrap();
    drop((second, replacement));
    assert_eq!(metrics.active_pending_opens.load(Ordering::Relaxed), 0);
    assert_eq!(admission.available_permits(), 2);
}

#[tokio::test(flavor = "current_thread")]
async fn request_gate_releases_before_response_headers_are_ready() {
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (both_requests_tx, both_requests_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (_, mut first_respond) = connection.accept().await.unwrap().unwrap();
        let (_, mut second_respond) = connection.accept().await.unwrap().unwrap();
        let _ = both_requests_tx.send(());
        let response = || {
            http::Response::builder()
                .status(200)
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap()
        };
        first_respond.send_response(response(), true).unwrap();
        second_respond.send_response(response(), true).unwrap();
        let _ = time::timeout(std::time::Duration::from_millis(200), connection.accept()).await;
    });
    let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client_task = tokio::spawn(async move {
        let _ = connection.await;
    });
    let pending_open_admission = Arc::new(tokio::sync::Semaphore::new(2));
    let request_gate = Arc::new(tokio::sync::Semaphore::new(1));
    let metrics = Arc::new(H2CarrierMetrics::default());
    let lease = H2CarrierLease {
        key_pin: OwnerKeyUsage::new(Arc::new(Notify::new())).pin(),
        sender,
        pending_open_admission: Arc::clone(&pending_open_admission),
        request_gate: Arc::clone(&request_gate),
        key: H2CarrierKey {
            generation: OwnerGeneration::new(91),
            digest: [0; 32],
        },
        instance_id: 1,
        tls_underlay: "test",
        owner: Weak::new(),
        metrics: Arc::clone(&metrics),
    };
    let request = |path: &str| {
        http::Request::builder()
            .method(http::Method::POST)
            .version(http::Version::HTTP_2)
            .uri(format!("https://h2.fixture.invalid/{path}"))
            .body(())
            .unwrap()
    };
    let deadline =
        || AbsoluteDeadline::from_now(Instant::now(), std::time::Duration::from_millis(500));

    let (first_response, _) = lease
        .open_request(request("first"), true, deadline(), "first")
        .await
        .unwrap();
    let (second_response, _) = time::timeout(
        std::time::Duration::from_millis(200),
        lease.open_request(request("second"), true, deadline(), "second"),
    )
    .await
    .expect("second request waited for the first response headers")
    .unwrap();
    assert_eq!(request_gate.available_permits(), 1);
    assert_eq!(metrics.active_pending_opens.load(Ordering::Relaxed), 2);
    time::timeout(std::time::Duration::from_millis(200), both_requests_rx)
        .await
        .expect("server did not receive both requests")
        .expect("server dropped request observation");
    first_response.await.unwrap();
    second_response.await.unwrap();
    assert_eq!(metrics.active_pending_opens.load(Ordering::Relaxed), 0);
    assert_eq!(pending_open_admission.available_permits(), 2);

    client_task.abort();
    let _ = client_task.await;
    server_task.abort();
    let _ = server_task.await;
}
