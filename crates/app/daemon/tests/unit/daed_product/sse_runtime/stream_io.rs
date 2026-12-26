use super::super::Duration;
use super::*;

async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let connect = tokio::spawn(tokio::net::TcpStream::connect(address));
    let (server, _) = listener.accept().await.unwrap();
    let client = connect.await.unwrap().unwrap();
    (server, client)
}

#[tokio::test(flavor = "current_thread")]
async fn peer_close_observer_detects_read_half_eof() {
    let (server, client) = tcp_pair().await;
    drop(client);
    tokio::time::timeout(Duration::from_secs(1), wait_sse_peer_closed(&server))
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn peer_close_observer_rejects_client_payload() {
    use tokio::io::AsyncWriteExt as _;

    let (server, mut client) = tcp_pair().await;
    client.write_all(b"x").await.unwrap();
    let error = tokio::time::timeout(Duration::from_secs(1), wait_sse_peer_closed(&server))
        .await
        .unwrap()
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
}
