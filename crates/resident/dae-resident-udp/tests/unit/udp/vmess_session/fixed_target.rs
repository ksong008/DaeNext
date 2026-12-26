use super::grpc::receive_vmess_grpc_payload;
use dae_outbound::shared_transport::websocket_accept_for_key;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::*;

#[tokio::test]
async fn websocket_handshake_preserves_first_frame_from_response_read() {
    let (mut client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let request = read_http_head(
            &mut server,
            HttpHeadReadOptions {
                max_bytes: 4096,
                read_timeout: None,
            },
        )
        .await
        .unwrap();
        let request = std::str::from_utf8(&request.head).unwrap();
        let key = request
            .lines()
            .find_map(|line| line.strip_prefix("Sec-WebSocket-Key: "))
            .unwrap();
        let accept = websocket_accept_for_key(key);
        let mut response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        )
        .into_bytes();
        response.extend_from_slice(&[0x82, 5]);
        response.extend_from_slice(b"first");
        server.write_all(&response).await.unwrap();
    });

    let leftover = websocket_handshake_async(
        &mut client,
        "fixture.example",
        "/ws",
        "VMess fixture WebSocket UDP",
    )
    .await
    .unwrap();
    server_task.await.unwrap();
    let mut state = AsyncWebSocketPayloadState::default();
    state.inject_leftover(leftover).unwrap();
    let mut reader = AsyncWebSocketPayloadReader::new(&mut client, &mut state);
    let mut payload = [0_u8; 5];
    reader.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"first");
}

#[tokio::test]
async fn httpupgrade_handshake_preserves_first_tunnel_payload() {
    let (mut client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let _request = read_http_head(
            &mut server,
            HttpHeadReadOptions {
                max_bytes: 4096,
                read_timeout: None,
            },
        )
        .await
        .unwrap();
        server
            .write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\nfirst")
            .await
            .unwrap();
    });

    let leftover = httpupgrade_handshake_async(
        &mut client,
        "fixture.example",
        "/upgrade",
        "VMess fixture HTTPUpgrade UDP",
    )
    .await
    .unwrap();
    server_task.await.unwrap();
    let mut stream = AsyncPrefixedStream::new(leftover, client);
    let mut payload = [0_u8; 5];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"first");
}

#[tokio::test]
async fn grpc_ready_only_response_read_does_not_wait_for_a_packet() {
    let (_tx, mut rx) = tokio::sync::mpsc::channel(1);
    let result = time::timeout(
        Duration::from_millis(50),
        receive_vmess_grpc_payload(&mut rx, UdpStreamReadMode::ReadyOnly),
    )
    .await
    .expect("ready-only VMess gRPC read must complete immediately")
    .unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn grpc_waiting_response_read_receives_later_packet() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let send = tokio::spawn(async move {
        tokio::task::yield_now().await;
        tx.send(Ok(b"response".to_vec())).await.unwrap();
    });
    let result = time::timeout(
        Duration::from_secs(1),
        receive_vmess_grpc_payload(&mut rx, UdpStreamReadMode::Wait),
    )
    .await
    .expect("waiting VMess gRPC read must receive the independently produced packet")
    .unwrap();
    send.await.unwrap();
    assert_eq!(result.as_deref(), Some(b"response".as_slice()));
}

#[tokio::test]
async fn grpc_response_reader_preserves_typed_failure() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    tx.send(Err("fixture response failure".to_owned()))
        .await
        .unwrap();
    let err = receive_vmess_grpc_payload(&mut rx, UdpStreamReadMode::Wait)
        .await
        .unwrap_err();
    assert_eq!(err, "fixture response failure");
}

#[test]
fn vmess_udp_response_uses_its_bound_target() {
    let target: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let mut session = VmessAeadUdpOverTcpSession::plain(
        "fixture-id".to_owned(),
        vmess::VMessBodySecurity::Aes128Gcm,
    );
    session
        .fixed_target
        .bind(target, "VMess AEAD UDP-over-TCP session")
        .unwrap();
    let response = vmess_udp_session_result(
        b"response".to_vec(),
        "tokio-stream-session",
        "stream-reused",
        None,
        session.fixed_target,
    );
    assert_eq!(
        response.validate_fixed_target(response.fixed_target_expectation(target)),
        UdpFixedTargetValidation::Validated
    );
}

#[tokio::test]
async fn owned_dns_sends_preserve_packet_boundaries_without_returned_scratch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (client, accepted) = tokio::join!(
        tokio::net::TcpStream::connect(listener.local_addr().unwrap()),
        listener.accept(),
    );
    let (mut server, _) = accepted.unwrap();
    let id = "00000000-0000-0000-0000-000000000001";
    let start = vmess::aead_udp_over_tcp_client_session_start_with_security(
        id,
        "192.0.2.1:53",
        &[],
        vmess::VMessBodySecurity::None,
    )
    .unwrap();
    let mut session =
        VmessAeadUdpOverTcpSession::plain(id.to_owned(), vmess::VMessBodySecurity::None);
    session.upload_buffer = start.upload.new_owned_chunk_buffer(0);
    session.upload_payload_offset = session.upload_buffer.len();
    session.upload = Some(start.upload);
    session.underlay = Some(VmessAeadUdpUnderlay::PlainTcp {
        stream: client.unwrap().into(),
    });
    for payload in [
        b"first".as_slice(),
        b"second-packet".as_slice(),
        b"third".as_slice(),
    ] {
        let send = session.begin_dns_send(payload).unwrap().unwrap();
        let done = send.future.await;
        assert!(done.result.is_ok());
        let packet = done.scratch.unwrap();
        let mut received = vec![0; packet.len()];
        server.read_exact(&mut received).await.unwrap();
        assert_eq!(received, packet);
        assert_eq!(&received[2..2 + payload.len()], payload);
        // Consume the frame without returning scratch, as gRPC does.
        drop(packet);
    }
}
