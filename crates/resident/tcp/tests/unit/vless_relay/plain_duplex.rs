use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn loopback() -> (TokioTcpStream, TokioTcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::join!(TokioTcpStream::connect(addr), listener.accept());
    (tx.unwrap(), rx.unwrap().0)
}

#[tokio::test]
async fn ready_records_keep_first_reply_and_drain_after_upload_half_close() {
    let (mut peer, mut inbound) = loopback().await;
    let (mut proxy, mut remote) = tokio::io::duplex(4096);
    let metrics = ResidentDataplaneMetrics::default();
    let upload = (0..98_315).map(|x| (x % 251) as u8).collect::<Vec<_>>();
    let download = (0..131_099).map(|x| (x % 239) as u8).collect::<Vec<_>>();
    let exchange = async {
        let relay = relay_vless_stream(
            &mut inbound,
            &mut proxy,
            ResidentStopSignal::shared(),
            b"init".to_vec(),
            &metrics,
            true,
        );
        let client = async {
            let mut byte = [0; 1];
            peer.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"X");
            peer.write_all(&upload).await.unwrap();
            peer.shutdown().await.unwrap();
            let mut data = Vec::new();
            peer.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, download);
        };
        let server = async {
            let mut initial = [0; 4];
            remote.read_exact(&mut initial).await.unwrap();
            assert_eq!(&initial, b"init");
            remote.write_all(&[0, 2, 1]).await.unwrap();
            tokio::task::yield_now().await;
            remote.write_all(&[2, b'X']).await.unwrap();
            let mut data = Vec::new();
            remote.read_to_end(&mut data).await.unwrap();
            assert_eq!(data, upload);
            remote.write_all(&download).await.unwrap();
            remote.shutdown().await.unwrap();
        };
        let (stats, (), ()) = tokio::join!(relay, client, server);
        let stats = stats.unwrap();
        assert!(stats.response_header_stripped);
        assert_eq!(stats.client_to_proxy, upload.len() + 4);
        assert_eq!(stats.proxy_to_client, download.len() + 1);
        assert_eq!(
            metrics.traffic_counters().upload_total,
            stats.client_to_proxy as u64
        );
        assert_eq!(
            metrics.traffic_counters().download_total,
            stats.proxy_to_client as u64
        );
    };
    tokio::time::timeout(std::time::Duration::from_secs(4), exchange)
        .await
        .unwrap();
}

#[tokio::test]
async fn cancellation_preserves_header_and_delivered_byte_count() {
    let (mut peer, mut inbound) = loopback().await;
    let (mut proxy, mut remote) = tokio::io::duplex(64);
    let metrics = ResidentDataplaneMetrics::default();
    let stop = ResidentStopSignal::shared();
    let relay = relay_vless_stream(
        &mut inbound,
        &mut proxy,
        stop.clone(),
        Vec::new(),
        &metrics,
        true,
    );
    let control = async {
        remote.write_all(&[0, 0, 42]).await.unwrap();
        let mut value = [0];
        peer.read_exact(&mut value).await.unwrap();
        assert_eq!(value, [42]);
        stop.store(true, std::sync::atomic::Ordering::Release);
    };
    let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        tokio::join!(relay, control)
    })
    .await
    .unwrap();
    let stats = result.unwrap();
    assert!(stats.response_header_stripped);
    assert_eq!(stats.proxy_to_client, 1);
}
