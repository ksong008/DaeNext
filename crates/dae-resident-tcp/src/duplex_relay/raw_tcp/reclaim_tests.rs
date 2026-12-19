use super::*;

#[tokio::test]
async fn raw_tcp_poll_keeps_upload_accounted_when_download_write_fails() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let _client = TokioTcpStream::connect(address).await.unwrap();
    let (mut inbound, _) = listener.accept().await.unwrap();
    let mut upstream = TokioTcpStream::connect(address).await.unwrap();
    let (mut direct, _) = listener.accept().await.unwrap();
    direct.writable().await.unwrap();
    inbound.writable().await.unwrap();
    inbound.shutdown().await.unwrap();

    let mut driver = RawTcpRelayDriver::with_buffer_size(DirectTcpRelayStats::default(), 1024);
    driver.upload.buffer = b"upload".to_vec();
    driver.upload.filled = driver.upload.buffer.len();
    driver.download.buffer = b"download".to_vec();
    driver.download.filled = driver.download.buffer.len();
    let metrics = ResidentDataplaneMetrics::default();

    let error =
        std::future::poll_fn(|cx| driver.poll_cycle(cx, &mut inbound, &mut direct, &metrics))
            .await
            .unwrap_err();
    assert!(
        error.contains("write direct TCP payload to client"),
        "{error}"
    );
    let mut received = [0; 6];
    upstream.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"upload");
    assert_eq!(
        metrics.traffic_counters().upload_total,
        received.len() as u64
    );
    assert_eq!(metrics.traffic_counters().download_total, 0);
}

#[test]
fn short_read_breaks_growth_and_only_drained_large_buffers_expire_early() {
    let mut direction = RawTcpRelayDirection::default();
    let initial = RAW_TCP_RELAY_INITIAL_BUFFER_SIZE;
    direction.prepare_read(4 * initial);
    let started = direction.buffer_last_used.unwrap();
    for n in [initial, 1, initial] {
        direction.record_read(n);
        direction.record_write(n);
        assert!(direction.full_reads < 2);
    }
    let later = started + Duration::from_secs(6);
    direction.reclaim_if_idle(later);
    assert_eq!(direction.buffer.len(), initial);
    direction.record_read(initial);
    direction.record_write(initial);
    assert_eq!(direction.full_reads, 2);
    direction.prepare_read(2 * initial);
    assert_eq!(direction.buffer.len(), 2 * initial);
    direction.record_read(9);
    direction.record_write(8);
    direction.reclaim_if_idle(later);
    assert_eq!(direction.buffer.len(), 2 * initial);
    direction.record_write(1);
    direction.reclaim_if_idle(later);
    assert_eq!(direction.buffer.capacity(), 0);
    direction.prepare_read(8192);
    assert_eq!(direction.buffer.len(), 8192);
}

#[tokio::test]
async fn reclaimed_direction_stays_empty_until_readable_and_preserves_pending_bytes() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TokioTcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut source, _) = listener.accept().await.unwrap();
    let mut output = TokioTcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut sink, _) = listener.accept().await.unwrap();
    let mut direction = RawTcpRelayDirection {
        buffer: vec![7; RAW_TCP_RELAY_BUFFER_SIZE],
        buffer_last_used: Some(time::Instant::now() - RAW_TCP_BUFFER_IDLE_TIMEOUT),
        filled: 3,
        ..RawTcpRelayDirection::default()
    };
    direction.reclaim_if_idle(time::Instant::now());
    assert_eq!(direction.buffer.capacity(), RAW_TCP_RELAY_BUFFER_SIZE);
    std::future::poll_fn(|cx| {
        direction.poll(
            cx,
            &mut source,
            &mut sink,
            RAW_TCP_RELAY_BUFFER_SIZE,
            "read",
            "write",
        )
    })
    .await
    .unwrap();
    let mut pending = [0; 3];
    output.read_exact(&mut pending).await.unwrap();
    assert_eq!(pending, [7; 3]);
    direction.buffer_last_used = Some(time::Instant::now() - RAW_TCP_BUFFER_IDLE_TIMEOUT);
    direction.reclaim_if_idle(time::Instant::now());
    assert_eq!(direction.buffer.capacity(), 0);
    assert!(
        time::timeout(
            Duration::from_millis(20),
            std::future::poll_fn(|cx| direction.poll(
                cx,
                &mut source,
                &mut sink,
                RAW_TCP_RELAY_BUFFER_SIZE,
                "read",
                "write"
            ))
        )
        .await
        .is_err()
    );
    assert_eq!(direction.buffer.capacity(), 0);
    client.write_all(b"resumed").await.unwrap();
    std::future::poll_fn(|cx| {
        direction.poll(
            cx,
            &mut source,
            &mut sink,
            RAW_TCP_RELAY_BUFFER_SIZE,
            "read",
            "write",
        )
    })
    .await
    .unwrap();
    let mut resumed = [0; 7];
    output.read_exact(&mut resumed).await.unwrap();
    assert_eq!(&resumed, b"resumed");
}
