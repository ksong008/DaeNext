use super::*;

#[tokio::test(flavor = "current_thread")]
async fn shadowsocks_2022_idle_relay_stops_without_polling() {
    let cipher = "2022-blake3-aes-128-gcm";
    let password = "AQIDBAUGBwgJCgsMDQ4PEA==";
    let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = listener.local_addr().unwrap();
    let mut proxy = TokioTcpStream::connect(endpoint).await.unwrap();
    let (_upstream, _) = listener.accept().await.unwrap();
    let (_client_side, mut relay_side) = tokio::io::duplex(64 * 1024);
    let stop = ResidentStopSignal::shared();
    let relay_stop = Arc::clone(&stop);
    let metrics = ResidentDataplaneMetrics::default();
    let relay = tokio::spawn(async move {
        relay_tcp_over_shadowsocks_2022_async(
            &mut relay_side,
            &mut proxy,
            relay_stop,
            "example.com:443",
            cipher,
            password,
            16,
            Vec::new(),
            &metrics,
        )
        .await
    });

    tokio::task::yield_now().await;
    stop.store(true, Ordering::Relaxed);
    let result = time::timeout(Duration::from_millis(50), relay)
        .await
        .expect("SS2022 relay did not observe stop broadcast")
        .unwrap();
    assert!(result.is_ok());
}

#[tokio::test]
async fn shadowsocks_2022_relay_uploads_client_data_before_server_response() {
    let cipher = "2022-blake3-aes-128-gcm";
    let password = "AQIDBAUGBwgJCgsMDQ4PEA==";
    let target = "example.com:80";
    let request = b"HEAD /generate_204 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let expected_request = request.clone();

    std::thread::spawn(move || {
        let result = (|| -> Result<(), String> {
            let (mut stream, _) = listener.accept().map_err(|err| err.to_string())?;
            let observed = dae_outbound::shadowsocks::read_ss2022_tcp_client_request_from_stream(
                &mut stream,
                cipher,
                password,
                expected_request.len(),
            )
            .map_err(|err| err.to_string())?;
            if observed.target != target {
                return Err(format!("target mismatch: {}", observed.target));
            }
            if observed.payload != expected_request {
                return Err("payload mismatch".to_owned());
            }
            Ok(())
        })();
        let _ = tx.send(result);
    });

    let mut proxy = TokioTcpStream::connect(endpoint).await.unwrap();
    let (mut client_side, mut relay_side) = tokio::io::duplex(64 * 1024);
    let stop = ResidentStopSignal::shared();
    let relay_stop = Arc::clone(&stop);
    let metrics = ResidentDataplaneMetrics::default();
    let relay = tokio::spawn(async move {
        relay_tcp_over_shadowsocks_2022_async(
            &mut relay_side,
            &mut proxy,
            relay_stop,
            target,
            cipher,
            password,
            16,
            Vec::new(),
            &metrics,
        )
        .await
    });

    client_side.write_all(&request).await.unwrap();
    client_side.flush().await.unwrap();
    let observed = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::task::spawn_blocking(move || rx.recv().unwrap()),
    )
    .await
    .expect("server observed client data before response")
    .unwrap();
    observed.unwrap();
    stop.store(true, Ordering::Relaxed);
    drop(client_side);
    let _ = tokio::time::timeout(Duration::from_secs(2), relay).await;
}

#[tokio::test]
async fn shadowsocks_2022_relay_keeps_downloading_after_client_half_close() {
    let cipher = "2022-blake3-aes-128-gcm";
    let password = "AQIDBAUGBwgJCgsMDQ4PEA==";
    let target = "example.com:80";
    let request = b"GET /large HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec();
    let response_payload = vec![0x42; 32 * 1024];
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = listener.local_addr().unwrap();
    let expected_request = request.clone();
    let expected_response = response_payload.clone();

    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request_bytes = Vec::new();
        std::io::Read::read_to_end(&mut stream, &mut request_bytes).unwrap();
        let request_salt = request_bytes[..16].to_vec();
        let observed = dae_outbound::shadowsocks::decode_client_request(
            cipher,
            password,
            &request_bytes,
            expected_request.len(),
        )
        .unwrap();
        assert_eq!(observed.target, target);
        assert_eq!(observed.payload, expected_request);
        std::thread::sleep(Duration::from_millis(250));
        let server_salt = [7_u8; 16];
        let response = dae_outbound::shadowsocks::encode_ss2022_tcp_server_response(
            cipher,
            password,
            &server_salt,
            &request_salt,
            &expected_response,
            dae_outbound::shadowsocks::ss2022_tcp_unix_timestamp_now(),
        )
        .unwrap();
        std::io::Write::write_all(&mut stream, &response).unwrap();
    });

    let mut proxy = TokioTcpStream::connect(endpoint).await.unwrap();
    let (mut client_side, mut relay_side) = tokio::io::duplex(128 * 1024);
    let stop = ResidentStopSignal::shared();
    let relay_stop = Arc::clone(&stop);
    let metrics = ResidentDataplaneMetrics::default();
    let relay = tokio::spawn(async move {
        relay_tcp_over_shadowsocks_2022_async(
            &mut relay_side,
            &mut proxy,
            relay_stop,
            target,
            cipher,
            password,
            16,
            Vec::new(),
            &metrics,
        )
        .await
    });

    client_side.write_all(&request).await.unwrap();
    client_side.shutdown().await.unwrap();
    let mut observed = vec![0_u8; response_payload.len()];
    tokio::time::timeout(
        Duration::from_secs(3),
        client_side.read_exact(&mut observed),
    )
    .await
    .expect("relay returned delayed response after upload EOF")
    .unwrap();
    assert_eq!(observed, response_payload);
    stop.store(true, Ordering::Relaxed);
    let relay_result = tokio::time::timeout(Duration::from_secs(2), relay)
        .await
        .unwrap()
        .unwrap();
    assert!(relay_result.unwrap().direct_to_client >= response_payload.len());
}
