use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use crate::ResidentStopSignal;
use dae_outbound::shared_transport::test_support::{
    self_signed_tls_identity, tls13_client_config, tls13_server_config,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use super::*;

#[tokio::test(flavor = "current_thread")]
async fn spawned_tunnel_forwards_tls_application_read_wake() {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let alpn = [b"http/1.1".to_vec()];
    let acceptor = tls13_server_config(&identity, &alpn).unwrap();
    let connector = tls13_client_config(&identity, &alpn).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let (first_poll_tx, first_poll_rx) = oneshot::channel();
    let mut tunnel = spawn_native_tcp_relay(|server_side, stop| async move {
        assert!(stop_tx.send(stop.listener()).is_ok());
        let mut tls = tokio_rustls::TlsAcceptor::from(acceptor.clone())
            .accept(server_side)
            .await
            .unwrap();
        let mut request = [0_u8; 1];
        tls.read_exact(&mut request).await.unwrap();
        first_poll_rx.await.unwrap();
        tls.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        tls.flush().await.unwrap();
    });
    let mut tls = tokio_rustls::TlsConnector::from(connector)
        .connect("localhost".try_into().unwrap(), &mut tunnel)
        .await
        .map_err(|error| error.to_string())
        .unwrap();
    tls.write_all(b"x").await.unwrap();
    tls.flush().await.unwrap();
    let mut first_poll_tx = Some(first_poll_tx);
    let mut buf = [0_u8; 32];
    let read = tokio::time::timeout(
        Duration::from_secs(1),
        std::future::poll_fn(|cx| {
            if let Some(tx) = first_poll_tx.take() {
                let _ = tx.send(());
            }
            let mut read_buf = ReadBuf::new(&mut buf);
            match Pin::new(&mut tls).poll_read(cx, &mut read_buf) {
                Poll::Ready(result) => Poll::Ready(result.map(|_| read_buf.filled().len())),
                Poll::Pending => Poll::Pending,
            }
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(read > 0);
    drop(tls);
    time::timeout(Duration::from_secs(1), stop_rx.await.unwrap().cancelled())
        .await
        .expect("relay completion did not notify the tunnel");
    cleanup_native_tcp_tunnel(tunnel.as_mut()).await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn cleanup_requests_stop_and_joins_the_relay() {
    let (probe, _relay) = tokio::io::duplex(64);
    let stop = ResidentStopSignal::shared();
    let mut listener = stop.listener();
    let task = tokio::spawn(async move { listener.cancelled().await });
    let mut tunnel = SpawnedNativeTcpTunnel::with_cleanup_grace(
        probe,
        task,
        Arc::clone(&stop),
        Duration::from_millis(10),
    );
    tokio::time::sleep(Duration::from_millis(20)).await;

    cleanup_native_tcp_tunnel(&mut tunnel).await.unwrap();

    assert!(stop.load(Ordering::Acquire));
    assert!(tunnel.task.is_none());
    assert!(!tunnel.abort_requested);
}

#[tokio::test(flavor = "current_thread")]
async fn cleanup_escalates_to_abort_and_awaits_cancellation() {
    let (probe, _relay) = tokio::io::duplex(64);
    let stop = ResidentStopSignal::shared();
    let task = tokio::spawn(std::future::pending::<()>());
    let mut tunnel =
        SpawnedNativeTcpTunnel::with_cleanup_grace(probe, task, stop, Duration::from_millis(10));

    tokio::time::timeout(
        Duration::from_secs(1),
        cleanup_native_tcp_tunnel(&mut tunnel),
    )
    .await
    .expect("cleanup timeout")
    .unwrap();

    assert!(tunnel.task.is_none());
    assert!(tunnel.abort_requested);
}

#[tokio::test(flavor = "multi_thread")]
async fn cleanup_awaits_cancellation_for_many_stalled_relays() {
    const STALLED_RELAY_COUNT: usize = 1_024;

    struct ActiveRelayGuard(Arc<AtomicUsize>);

    impl Drop for ActiveRelayGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::AcqRel);
        }
    }

    let active_relays = Arc::new(AtomicUsize::new(0));
    let mut tunnels = Vec::with_capacity(STALLED_RELAY_COUNT);
    for _ in 0..STALLED_RELAY_COUNT {
        let (probe, _relay) = tokio::io::duplex(64);
        let stop = ResidentStopSignal::shared();
        let task_active_relays = Arc::clone(&active_relays);
        let task = tokio::spawn(async move {
            task_active_relays.fetch_add(1, Ordering::AcqRel);
            let _active = ActiveRelayGuard(task_active_relays);
            std::future::pending::<()>().await;
        });
        tunnels.push(SpawnedNativeTcpTunnel::with_cleanup_grace(
            probe,
            task,
            stop,
            Duration::ZERO,
        ));
    }

    time::timeout(Duration::from_secs(5), async {
        while active_relays.load(Ordering::Acquire) != STALLED_RELAY_COUNT {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("stalled relay startup timeout");

    let mut cleanups = tokio::task::JoinSet::new();
    for mut tunnel in tunnels {
        cleanups.spawn(async move {
            cleanup_native_tcp_tunnel(&mut tunnel).await.unwrap();
            assert!(tunnel.task.is_none());
            assert!(tunnel.abort_requested);
        });
    }
    time::timeout(Duration::from_secs(5), async {
        while let Some(result) = cleanups.join_next().await {
            result.unwrap();
        }
    })
    .await
    .expect("stalled relay cleanup timeout");

    assert_eq!(active_relays.load(Ordering::Acquire), 0);
}
