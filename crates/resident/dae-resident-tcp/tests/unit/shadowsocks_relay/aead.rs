use super::*;

#[tokio::test(flavor = "current_thread")]
async fn continuous_shadowsocks_upload_does_not_block_response_salt() {
    let inbound_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let inbound_addr = inbound_listener.local_addr().unwrap();
    let mut client = TokioTcpStream::connect(inbound_addr).await.unwrap();
    let (mut inbound, _) = inbound_listener.accept().await.unwrap();

    let proxy_listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let mut proxy = TokioTcpStream::connect(proxy_addr).await.unwrap();
    let (mut upstream, _) = proxy_listener.accept().await.unwrap();

    let cipher = "aes-128-gcm";
    let password = "resident-shadowsocks-aead-duplex";
    let client_salt = [7_u8; 16];
    let server_salt = [9_u8; 16];
    let mut server_encoder = AeadStreamCodec::new(cipher, password, &server_salt).unwrap();
    let metrics = ResidentDataplaneMetrics::default();
    let stop = ResidentStopSignal::shared();
    let relay = relay_tcp_over_shadowsocks_aead_async(
        &mut inbound,
        &mut proxy,
        stop.clone(),
        "example.com:443",
        cipher,
        password,
        client_salt.len(),
        Vec::new(),
        &metrics,
    );

    let peer = async move {
        let mut observed_salt = [0_u8; 16];
        upstream.read_exact(&mut observed_salt).await.unwrap();
        let mut request_decoder = AeadStreamCodec::new(cipher, password, &observed_salt).unwrap();
        let _target = dae_outbound::shadowsocks::read_encrypted_chunk_from_async_stream(
            &mut upstream,
            &mut request_decoder,
        )
        .await
        .unwrap();
        upstream.write_all(&server_salt).await.unwrap();
        let response = server_encoder.encrypt_chunk(b"response-ready").unwrap();
        upstream.write_all(&response).await.unwrap();

        let mut sent = 0_usize;
        while sent < 2 * 1024 * 1024 {
            client.write_all(&[0x5a; 16 * 1024]).await.unwrap();
            sent += 16 * 1024;
            if sent == 64 * 1024 {
                let mut response = [0_u8; 14];
                time::timeout(Duration::from_secs(1), client.read_exact(&mut response))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&response, b"response-ready");
                stop.store(true, Ordering::Release);
                break;
            }
        }
    };

    let (relay_result, ()) = tokio::join!(relay, peer);
    relay_result.unwrap();
}
