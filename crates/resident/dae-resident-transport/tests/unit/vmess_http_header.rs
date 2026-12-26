use super::*;

#[test]
fn request_normalizes_path_without_changing_host() {
    assert_eq!(
        vmess_http_header_request("header.fixture.invalid", "resource"),
        b"GET /resource HTTP/1.1\r\nHost: header.fixture.invalid\r\nConnection: keep-alive\r\n\r\n"
    );
}

#[tokio::test]
async fn response_head_is_removed_without_losing_coalesced_payload() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut request = Vec::new();
        let mut byte = [0_u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            server.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        assert!(request.starts_with(b"GET /vmess HTTP/1.1\r\n"));
        server
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\nvmess-payload")
            .await
            .unwrap();
    });
    let mut stream = open_vmess_http_header_stream(client, "header.fixture.invalid", "/vmess")
        .await
        .unwrap();
    let mut payload = [0_u8; 13];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"vmess-payload");
    server_task.await.unwrap();
}

#[tokio::test]
async fn response_head_without_coalesced_payload_waits_for_body() {
    let (client, mut server) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let mut request = Vec::new();
        let mut byte = [0_u8; 1];
        while !request.ends_with(b"\r\n\r\n") {
            server.read_exact(&mut byte).await.unwrap();
            request.push(byte[0]);
        }
        server
            .write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        server.flush().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        server.write_all(b"vmess-payload").await.unwrap();
    });
    let mut stream = open_vmess_http_header_stream(client, "header.fixture.invalid", "/vmess")
        .await
        .unwrap();
    let mut payload = [0_u8; 13];
    stream.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"vmess-payload");
    server_task.await.unwrap();
}
