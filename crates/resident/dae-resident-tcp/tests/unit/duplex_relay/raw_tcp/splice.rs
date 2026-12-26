use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn sockets() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    (listener.accept().await.unwrap().0, peer)
}

fn direction() -> RawTcpRelayDirection {
    RawTcpRelayDirection {
        read_size: 32768,
        ..Default::default()
    }
}

async fn transfer_once(d: &mut RawTcpRelayDirection, src: &TcpStream, dst: &TcpStream) {
    src.readable().await.unwrap();
    assert!(try_transfer(d, src, dst, 65536, "read", "write").unwrap());
}

#[tokio::test]
async fn blocked_write_drains_the_pipe_and_cancellation_cannot_pollute_the_next_flow() {
    let (src, mut client) = sockets().await;
    let (blocked, _unread) = sockets().await;
    // Saturate the sender without ever draining the peer.
    client.write_all(b"first").await.unwrap();
    src.readable().await.unwrap();
    blocked.writable().await.unwrap();
    let fill = [9; 65536];
    loop {
        match blocked.try_write(&fill) {
            Ok(n) => assert!(n > 0),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("{e}"),
        }
    }
    // Do not yield to the I/O driver after clearing write readiness.
    let mut first = direction();
    assert!(try_transfer(&mut first, &src, &blocked, 65536, "read", "write").unwrap());
    assert_eq!(first.pending, b"first");
    assert_eq!(first.delivered_bytes, 0);
    drop(first);

    let (src, mut client) = sockets().await;
    let (dst, mut receiver) = sockets().await;
    dst.writable().await.unwrap();
    client.write_all(b"later").await.unwrap();
    let mut next = direction();
    transfer_once(&mut next, &src, &dst).await;
    assert_eq!(next.delivered_bytes, 5);
    assert!(next.pending.is_empty());
    let mut got = [0; 5];
    receiver.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"later");
}

#[tokio::test]
async fn unavailable_pipe_falls_back_before_consuming_input() {
    let (mut src, mut client) = sockets().await;
    let (mut dst, mut receiver) = sockets().await;
    PIPE.with(|p| {
        let mut slot = p.borrow_mut();
        slot.empty = None;
        slot.backoff();
    });
    client.write_all(b"ordinary").await.unwrap();
    let mut relay = direction();
    std::future::poll_fn(|cx| relay.poll(cx, &mut src, &mut dst, 65536, "read", "write"))
        .await
        .unwrap();
    while !relay.pending.is_empty() {
        std::future::poll_fn(|cx| relay.poll(cx, &mut src, &mut dst, 65536, "read", "write"))
            .await
            .unwrap();
    }
    assert_eq!(relay.delivered_bytes, 8);
    let mut got = [0; 8];
    receiver.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ordinary");
    assert!(should_fallback(&io::Error::from_raw_os_error(libc::EPERM)));
    assert!(!should_fallback(&io::Error::from_raw_os_error(
        libc::ECONNRESET
    )));
}
