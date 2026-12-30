use std::pin::Pin;
use std::task::Poll;

use ::protocols::shared_transport::test_support::{
    self_signed_tls_identity, tls13_client_config, tls13_server_config,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::oneshot;

/// Reproduces the handoff shape used by the native HTTPS probe: the inner
/// TLS application read is polled before the peer has written its first
/// application record, then the peer writes and the same read must wake.
#[tokio::test(flavor = "current_thread")]
async fn tls_application_read_wakes_after_duplex_peer_write() {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let alpn = [b"http/1.1".to_vec()];
    let acceptor = tls13_server_config(&identity, &alpn).unwrap();
    let connector = tls13_client_config(&identity, &alpn).unwrap();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (first_poll_tx, first_poll_rx) = oneshot::channel();

    let server = tokio::spawn(async move {
        let mut tls = tokio_rustls::TlsAcceptor::from(acceptor.clone())
            .accept(server_io)
            .await
            .unwrap();
        let mut request = [0_u8; 1];
        tls.read_exact(&mut request).await.unwrap();
        first_poll_rx.await.unwrap();
        tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
    });

    let mut tls = tokio_rustls::TlsConnector::from(connector)
        .connect("localhost".try_into().unwrap(), client_io)
        .await
        .unwrap();
    tls.write_all(b"x").await.unwrap();
    tls.flush().await.unwrap();

    let read_task = tokio::spawn(async move {
        let mut tls = tls;
        let mut buf = [0_u8; 32];
        let mut first_poll_tx = Some(first_poll_tx);
        std::future::poll_fn(move |cx| {
            // Signal only after the read future is actually polled. The
            // server is blocked on this signal and therefore cannot make
            // the first poll spuriously Ready.
            if let Some(tx) = first_poll_tx.take() {
                let _ = tx.send(());
            }
            let mut read_buf = ReadBuf::new(&mut buf);
            match Pin::new(&mut tls).poll_read(cx, &mut read_buf) {
                Poll::Ready(result) => Poll::Ready(result.map(|_| read_buf.filled().len())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
        .unwrap()
    });

    let read = tokio::time::timeout(std::time::Duration::from_secs(1), read_task)
        .await
        .unwrap()
        .unwrap();
    assert!(read > 0);
    server.await.unwrap();
}

#[test]
fn expected_codes_are_explicit_and_queries_do_not_change_path_rules() {
    use super::probe_status_matches;
    for status in [200, 204, 299, 300, 302, 400, 403, 429, 499] {
        assert!(probe_status_matches("/", status, &[]));
    }
    for status in [100, 199, 500, 502, 599] {
        assert!(!probe_status_matches("/", status, &[]));
    }
    assert!(!probe_status_matches("/", 400, &[204]));
    assert!(probe_status_matches("/", 503, &[503]));
    assert!(probe_status_matches("/", 302, &[200, 302]));
    assert!(!probe_status_matches("/", 204, &[200, 302]));
    assert!(!probe_status_matches("/a/generate_204?t=123", 302, &[302]));
    assert!(probe_status_matches("/generate_204?next=/", 204, &[]));
    assert!(probe_status_matches("/generate_302", 302, &[]));
    assert!(!probe_status_matches("/?next=/generate_503", 503, &[]));
}
