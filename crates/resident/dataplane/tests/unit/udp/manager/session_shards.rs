use std::time::Duration;

use tokio::sync::oneshot;

use super::*;

#[tokio::test]
async fn dropping_session_shard_pool_aborts_shards() {
    struct DropSignal(Option<oneshot::Sender<()>>);

    impl Drop for DropSignal {
        fn drop(&mut self) {
            let _ = self.0.take().expect("drop signal sender").send(());
        }
    }

    let (signal_tx, signal_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _signal = DropSignal(Some(signal_tx));
        std::future::pending::<()>().await;
        Value::Null
    });
    tokio::task::yield_now().await;

    let pool = ResidentUdpSessionShardPool {
        handle: ResidentUdpSessionShardHandle {
            senders: Arc::new(Vec::new()),
            closing: Arc::new(AtomicBool::new(false)),
            metrics: Arc::new(ResidentDataplaneMetrics::default()),
            event_file: PathBuf::new(),
            event_lock: Arc::new(Mutex::new(())),
        },
        maintenance: tokio::sync::watch::channel(()).0,
        stops: Vec::new(),
        tasks: vec![task],
    };
    drop(pool);

    assert!(
        time::timeout(Duration::from_secs(1), signal_rx)
            .await
            .is_ok()
    );
}

#[test]
fn udp_queue_slots_do_not_inline_the_route_or_duplicate_endpoints() {
    use std::mem::size_of;
    let actor = size_of::<ManagedUdpPacket>();
    let shard = size_of::<ResidentUdpShardPacket>();
    eprintln!(
        "UDP slots actor={actor} shard={shard} proxy={} direct={} pin={} key={} upstream={}",
        size_of::<ResidentUdpProxyShardPacket>(),
        size_of::<ResidentUdpDirectShardPacket>(),
        size_of::<ResidentUdpPinnedRoute>(),
        size_of::<UdpSessionKey>(),
        size_of::<UdpSessionUpstream>()
    );
    assert_eq!(actor, size_of::<ManagedDirectUdpPacket>());
    assert!(
        actor <= size_of::<UdpPayload>() + size_of::<ResidentUdpWorkGuard>() + size_of::<usize>()
    );
    assert!(size_of::<ResidentUdpProxyShardPacket>() < actor + size_of::<UdpSessionKey>());
    assert!(shard <= size_of::<ResidentUdpDirectShardPacket>() + size_of::<usize>());
}
