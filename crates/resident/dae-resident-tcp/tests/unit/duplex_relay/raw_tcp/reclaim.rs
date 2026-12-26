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
    driver.upload.pending = b"upload".to_vec();
    driver.download.pending = b"download".to_vec();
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
fn growth_requires_consecutive_full_reads_and_respects_the_cap() {
    let initial = RAW_TCP_RELAY_INITIAL_BUFFER_SIZE;
    let limit = initial * 4;
    let mut direction = RawTcpRelayDirection {
        read_size: initial,
        ..Default::default()
    };
    for n in [initial, 1, initial] {
        direction.record_read(n, limit);
        assert_eq!(direction.read_size, initial);
    }
    for expected in [2, 2, 4, 4, 4] {
        direction.record_read(direction.read_size, limit);
        assert_eq!(direction.read_size, initial * expected);
    }
}

#[tokio::test]
async fn pending_suffix_drains_before_new_input_and_releases_its_storage() {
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
        pending: vec![1, 2, 7, 7, 7],
        written: 2,
        ..Default::default()
    };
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
    assert_eq!(direction.pending.capacity(), 0);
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
    assert_eq!(direction.pending.capacity(), 0);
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
    assert_eq!(direction.pending.capacity(), 0);
    assert_eq!(direction.delivered_bytes, 10);
}
