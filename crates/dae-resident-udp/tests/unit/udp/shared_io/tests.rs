use super::*;
use crate::ProxyDnsUdpSend;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn partial_stream_send_allows_receiving_but_requires_session_reset_on_cancel() {
    let (client, mut server) = tokio::io::duplex(4);
    let mut reader = UdpSharedIo::from(client);
    let mut send = ProxyDnsUdpSend::stream(reader.share().unwrap(), vec![7; 32], false);
    std::future::poll_fn(|cx| {
        assert!(send.future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    let mut prefix = [0; 4];
    server.read_exact(&mut prefix).await.unwrap();
    assert_eq!(
        prefix, [7; 4],
        "the writer really emitted only a frame prefix"
    );
    server.write_all(&[1, 2, 3, 4]).await.unwrap();
    let mut response = [0; 4];
    reader.read_exact(&mut response).await.unwrap();
    assert_eq!(response, [1, 2, 3, 4]);
    assert!(send.reset_on_cancel);
    drop(send);
}
