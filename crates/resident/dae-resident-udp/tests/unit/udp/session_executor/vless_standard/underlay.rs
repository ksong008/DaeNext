use dae_outbound_stream::shared_transport::websocket_accept_for_key;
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
        "VLESS fixture WebSocket UDP",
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
        "VLESS fixture HTTPUpgrade UDP",
    )
    .await
    .unwrap();
    server_task.await.unwrap();
    let mut stream = AsyncPrefixedStream::new(leftover, client);
    let mut payload = [0_u8; 5];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"first");
}
