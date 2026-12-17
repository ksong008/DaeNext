use super::*;
use bytes::Buf;
use dae_outbound_quic::test_support::{
    boring_quic_server_config, boring_quic_server_endpoint, self_signed_tls_identity,
};
use tokio::sync::oneshot;

const TARGET: &str = "192.0.2.1:5300";
const PEER: &str = "127.0.0.1:32123";
const TEST_TIMEOUT: Duration = Duration::from_secs(3);
static EVENT_CAPTURE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct PacketUpActor {
    sender: mpsc::Sender<ManagedUdpPacket>,
    replies: mpsc::Receiver<Vec<u8>>,
    actor: JoinHandle<()>,
    reply_task: JoinHandle<()>,
    context: UdpSessionActorContext,
    proxy: ResidentProxyBinding,
}

impl PacketUpActor {
    fn start(server: SocketAddr, post_limit: i32, batch_limit: usize, interval_ms: i32) -> Self {
        let mut plan = super::super::chain_execution_tests::proxy_plan(
            ResidentProxyProtocolPlan::VlessVisionTcpTls {
                key: [7; 16],
                encryption: None,
            },
        );
        plan.protocol = "vless";
        plan.server_host = server.ip().to_string();
        plan.server_port = server.port();
        plan.server_name = "localhost".to_owned();
        plan.stream_host = plan.server_name.clone();
        plan.net = "xhttp".to_owned();
        plan.stream_path = "/xhttp".to_owned();
        plan.tls = "tls".to_owned();
        plan.alpn = vec!["h3".to_owned()];
        plan.allow_insecure = true;
        plan.xhttp_settings.sc_max_each_post_bytes = Some((post_limit, post_limit));
        plan.xhttp_settings.sc_min_posts_interval_ms = Some((interval_ms, interval_ms));
        let proxy = super::super::chain_execution_tests::proxy_binding(&plan);
        assert!(matches!(
            UdpSessionExecutor::new_proxy_packet(proxy.plan()),
            UdpSessionExecutor::VlessXhttpH3(_)
        ));
        let metrics = Arc::new(ResidentDataplaneMetrics::default());
        let (udp_reply, replies, reply_task) =
            super::super::reply::test_reply_handle(Arc::clone(&metrics));
        let context = Arc::new(UdpSessionSharedContext {
            event_file: PathBuf::from("/dev/null"),
            event_lock: Arc::new(Mutex::new(())),
            metrics,
            udp_reply,
            active_sessions: Arc::new(AtomicUsize::new(0)),
            hysteria2_owner_registry: None,
            tuic_owner_registry: None,
            juicity_owner_registry: None,
            anytls_owner_registry: None,
            session_idle_timeout: Duration::from_secs(30),
            proxy_session_idle_timeout: Duration::from_secs(30),
            response_buffer_idle_timeout: Duration::from_secs(30),
            outbound_send_batch_limit: batch_limit,
            actor_stop: ResidentStopSignal::shared(),
        });
        let key = UdpSessionKey::new(&proxy, PEER.parse().unwrap(), TARGET.parse().unwrap());
        let (sender, receiver) = mpsc::channel(16);
        let actor = tokio::spawn(run_udp_session_actor(key, Arc::clone(&context), receiver));
        Self {
            sender,
            replies,
            actor,
            reply_task,
            context,
            proxy,
        }
    }

    fn send(&self, payload: &[u8]) {
        let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sender
            .send_to(payload, receiver.local_addr().unwrap())
            .unwrap();
        let mut packet = dae_datapath::udp_io::recv_udp_with_original_dst(&receiver, 2048).unwrap();
        packet.peer = PEER.parse().unwrap();
        let target = TARGET.parse().unwrap();
        packet.original_dst = Some(target);
        assert!(
            self.sender
                .try_send(ManagedUdpPacket {
                    work: None,
                    packet,
                    original_dst: target,
                    proxy: self.proxy.clone(),
                    data_udp_network_type: None,
                    data_udp_availability: ResidentDataUdpAvailabilityHandle::new(|_, _| {}),
                    force_proxy_packet: true,
                    dscp: 0,
                })
                .is_ok()
        );
    }

    async fn finish(&mut self) {
        time::timeout(Duration::from_secs(15), &mut self.actor)
            .await
            .unwrap()
            .unwrap();
    }
}

impl Drop for PacketUpActor {
    fn drop(&mut self) {
        self.actor.abort();
        self.reply_task.abort();
    }
}

async fn capture_actor_events() -> (impl Drop, std::sync::mpsc::Receiver<serde_json::Value>) {
    struct ResetSink {
        _guard: tokio::sync::MutexGuard<'static, ()>,
    }
    impl Drop for ResetSink {
        fn drop(&mut self) {
            dae_resident_core::events::set_event_log_sink(None);
        }
    }
    let guard = EVENT_CAPTURE.lock().await;
    let (sender, receiver) = std::sync::mpsc::channel();
    // The actor tests use current-thread runtimes. Ignore events emitted by
    // unrelated tests running on other threads.
    let owner = std::thread::current().id();
    dae_resident_core::events::set_event_log_sink(Some(Arc::new(move |event| {
        if std::thread::current().id() == owner {
            let _ = sender.send(event.clone());
        }
    })));
    (ResetSink { _guard: guard }, receiver)
}

#[tokio::test]
async fn session_start_includes_packet_metadata_before_any_packet() {
    let (_capture, events) = capture_actor_events().await;
    let mut actor = PacketUpActor::start("127.0.0.1:443".parse().unwrap(), 1024, 1, 0);
    let key = UdpSessionKey::new(&actor.proxy, PEER.parse().unwrap(), TARGET.parse().unwrap());
    tokio::task::yield_now().await;
    let started = events.try_recv().unwrap();
    assert_eq!(started["event"], "udp_session_started");
    assert_eq!(started["packetSession"], key.to_value());
    assert!(started["packetSession"]["sourceContract"].is_object());
    actor.context.actor_stop.store(true, Ordering::Release);
    actor.finish().await;
}

type PeerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

fn packet_up_server() -> quinn::Endpoint {
    packet_up_server_with_transport(quinn::TransportConfig::default())
}

fn packet_up_server_with_transport(transport: quinn::TransportConfig) -> quinn::Endpoint {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    let config =
        boring_quic_server_config(&identity, &[b"h3".to_vec()], Arc::new(transport)).unwrap();
    boring_quic_server_endpoint(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

async fn read_post(mut request: PeerStream) -> (Vec<u8>, PeerStream) {
    let mut body = Vec::new();
    while let Some(mut chunk) = request.recv_data().await.unwrap() {
        let len = chunk.remaining();
        body.extend_from_slice(&chunk.copy_to_bytes(len));
    }
    (body, request)
}

async fn post_status(mut request: PeerStream, status: http::StatusCode) {
    request
        .send_response(http::Response::builder().status(status).body(()).unwrap())
        .await
        .unwrap();
    request.finish().await.unwrap();
}

async fn next_request(
    server: &mut h3::server::Connection<h3_quinn::Connection, Bytes>,
    method: http::Method,
) -> PeerStream {
    let (request, stream) = server
        .accept()
        .await
        .unwrap()
        .unwrap()
        .resolve_request()
        .await
        .unwrap();
    assert_eq!(request.method(), method);
    stream
}

async fn open_peer(
    endpoint: quinn::Endpoint,
) -> (
    quinn::Endpoint,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
    PeerStream,
) {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let mut server = h3::server::Connection::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let mut download = next_request(&mut server, http::Method::GET).await;
    download
        .send_response(http::Response::new(()))
        .await
        .unwrap();
    (endpoint, server, download)
}

#[tokio::test]
async fn packet_up_actor_preserves_old_reply_when_next_batch_fails() {
    if cfg!(feature = "test-scalar-udp-send") {
        return;
    }
    let (_capture, events) = capture_actor_events().await;
    let endpoint = packet_up_server();
    let mut actor = PacketUpActor::start(endpoint.local_addr().unwrap(), 1024, 8, 150);
    let (first, first_post) = oneshot::channel();
    let (release, released) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (_endpoint, mut server, mut download) = open_peer(endpoint).await;
        let (_, upload) = read_post(next_request(&mut server, http::Method::POST).await).await;
        // Keep the earlier completion pending until the actor dequeues both
        // frames and is waiting to send the next POST.
        first.send(()).unwrap();
        released.await.unwrap();
        download
            .send_data(Bytes::from_static(b"\0\0\0\x04pong"))
            .await
            .unwrap();
        post_status(upload, http::StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(!matches!(server.accept().await, Ok(Some(_))));
    });
    actor.send(b"first");
    time::timeout(Duration::from_secs(3), first_post)
        .await
        .unwrap()
        .unwrap();
    actor.send(b"a");
    actor.send(b"b");
    time::timeout(TEST_TIMEOUT, async {
        while actor.sender.capacity() != actor.sender.max_capacity() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    release.send(()).unwrap();
    let reply = time::timeout(Duration::from_secs(3), actor.replies.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply, b"pong");
    actor.finish().await;
    let errors: Vec<_> = events
        .try_iter()
        .filter_map(|event| event["error"].as_str().map(str::to_owned))
        .collect();
    assert!(
        errors.iter().any(|error| error.contains("503")),
        "{errors:?}"
    );
    assert_eq!(
        errors
            .iter()
            .filter(|error| error.contains("submitted 0/6 bytes"))
            .count(),
        2,
        "{errors:?}"
    );
    assert!(actor.replies.try_recv().is_err());
    time::timeout(TEST_TIMEOUT, peer).await.unwrap().unwrap();
}

#[tokio::test]
async fn packet_up_actor_reports_prefix_when_later_post_submission_fails() {
    let (_capture, events) = capture_actor_events().await;
    let endpoint = packet_up_server();
    let mut actor = PacketUpActor::start(endpoint.local_addr().unwrap(), 64, 8, 200);
    let (ready, initial_post) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (_endpoint, mut server, mut download) = open_peer(endpoint).await;
        let (_, upload) = read_post(next_request(&mut server, http::Method::POST).await).await;
        post_status(upload, http::StatusCode::OK).await;
        ready.send(()).unwrap();

        let mut frame = vec![0, 130];
        frame.extend(0..130);
        let (prefix, first) = read_post(next_request(&mut server, http::Method::POST).await).await;
        assert_eq!(prefix, frame[..64]);
        post_status(first, http::StatusCode::OK).await;
        let (middle, second) = read_post(next_request(&mut server, http::Method::POST).await).await;
        assert_eq!(middle, frame[64..128]);
        download
            .send_data(Bytes::from_static(b"\0\0\0\x04pong"))
            .await
            .unwrap();
        post_status(second, http::StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(!matches!(server.accept().await, Ok(Some(_))));
    });
    actor.send(b"initial");
    time::timeout(Duration::from_secs(3), initial_post)
        .await
        .unwrap()
        .unwrap();
    actor.send(&(0..130).collect::<Vec<u8>>());
    assert_eq!(
        time::timeout(Duration::from_secs(3), actor.replies.recv())
            .await
            .unwrap()
            .unwrap(),
        b"pong"
    );
    actor.finish().await;
    let errors: Vec<_> = events
        .try_iter()
        .filter_map(|event| event["error"].as_str().map(str::to_owned))
        .collect();
    assert!(
        errors.iter().any(|error| error.contains("503")),
        "{errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|error| error.contains("submitted 128/132 bytes")),
        "{errors:?}"
    );
    assert!(actor.replies.try_recv().is_err());
    time::timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn packet_up_actor_stop_drops_dequeued_deferred_and_queued_work_once() {
    if cfg!(feature = "test-scalar-udp-send") {
        return;
    }
    let (_capture, events) = capture_actor_events().await;
    let endpoint = packet_up_server();
    let mut actor = PacketUpActor::start(endpoint.local_addr().unwrap(), 16, 8, 2_000);
    let (ready, initial_post) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (_endpoint, mut server, _download) = open_peer(endpoint).await;
        // The initial request includes the VLESS header, so it spans two POSTs.
        for _ in 0..2 {
            let (_, upload) = read_post(next_request(&mut server, http::Method::POST).await).await;
            post_status(upload, http::StatusCode::OK).await;
        }
        ready.send(()).unwrap();
        assert!(!matches!(server.accept().await, Ok(Some(_))));
    });
    actor.send(b"hi");
    time::timeout(Duration::from_secs(4), initial_post)
        .await
        .unwrap()
        .unwrap();
    for payload in [b"a".as_slice(), b"b", b"0123456789", b"c"] {
        actor.send(payload);
    }
    // Two complete frames are dequeued, the non-fitting frame is deferred, and
    // the last frame is still in the queue when cancellation interrupts pacing.
    time::timeout(Duration::from_secs(1), async {
        while actor.sender.capacity() != 15 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    actor.context.actor_stop.store(true, Ordering::Release);
    actor.finish().await;
    assert_eq!(
        actor.context.metrics.snapshot()["udpSessionQueuedDropped"],
        4
    );
    assert_eq!(
        actor.context.metrics.snapshot()["udpSessionQueuedDroppedBytes"],
        13
    );
    let stopped = events
        .try_iter()
        .find(|event| event["event"] == "udp_session_stopped")
        .unwrap();
    assert_eq!(stopped["reason"], "generation-stop");
    assert_eq!(stopped["queued_dropped"], 4);
    time::timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn packet_up_actor_flush_timeout_stops_without_replaying_batch() {
    if cfg!(feature = "test-scalar-udp-send") {
        return;
    }
    let (_capture, events) = capture_actor_events().await;
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(1024_u32.into());
    let endpoint = packet_up_server_with_transport(transport);
    let mut actor = PacketUpActor::start(endpoint.local_addr().unwrap(), 8192, 8, 150);
    let (ready, initial_post) = oneshot::channel();
    let peer = tokio::spawn(async move {
        let (_endpoint, mut server, _download) = open_peer(endpoint).await;
        let (_, upload) = read_post(next_request(&mut server, http::Method::POST).await).await;
        post_status(upload, http::StatusCode::OK).await;
        ready.send(()).unwrap();
        let mut upload = next_request(&mut server, http::Method::POST).await;
        let mut prefix = Vec::new();
        while prefix.len() < 2 {
            let Some(mut data) = upload.recv_data().await.unwrap() else {
                break;
            };
            let len = data.remaining();
            prefix.extend_from_slice(&data.copy_to_bytes(len));
        }
        assert!(prefix.starts_with(&2048_u16.to_be_bytes()));
        assert!(prefix.len() < 4100);
        // Leave the remainder of the POST blocked by QUIC flow control.
        assert!(!matches!(server.accept().await, Ok(Some(_))));
    });
    actor.send(b"first");
    time::timeout(TEST_TIMEOUT, initial_post)
        .await
        .unwrap()
        .unwrap();
    actor.send(&[0x61; 2048]);
    actor.send(&[0x62; 2048]);
    actor.finish().await;
    let mut errors = 0;
    for event in events.try_iter() {
        if event["error"]
            == "UDP outbound batch send timed out; xHTTP PacketUp submitted 0/4100 bytes"
        {
            errors += 1;
        }
    }
    assert_eq!(errors, 2);
    assert_eq!(
        actor.context.metrics.snapshot()["udpSessionQueuedDropped"],
        0
    );
    time::timeout(TEST_TIMEOUT, peer).await.unwrap().unwrap();
}

#[tokio::test]
async fn packet_up_actor_scalar_timeout_does_not_replay_submitted_prefix() {
    let (_capture, events) = capture_actor_events().await;
    let mut transport = quinn::TransportConfig::default();
    // The first client request stream is the GET; leave space for one POST.
    transport.max_concurrent_bidi_streams(2_u32.into());
    let endpoint = packet_up_server_with_transport(transport);
    let mut actor = PacketUpActor::start(endpoint.local_addr().unwrap(), 64, 1, 1);
    let peer = tokio::spawn(async move {
        let (_endpoint, mut server, _download) = open_peer(endpoint).await;
        let (prefix, _upload) =
            read_post(next_request(&mut server, http::Method::POST).await).await;
        assert_eq!(prefix.len(), 64);
        assert!(!matches!(server.accept().await, Ok(Some(_))));
    });
    actor.send(&[0x42; 128]);
    actor.finish().await;
    assert!(events.try_iter().any(|event| {
        event["error"].as_str().is_some_and(|error| {
            error.contains("UDP session executor timed out")
                && error.contains("PacketUp submitted 64/")
        })
    }));
    assert!(actor.replies.try_recv().is_err());
    time::timeout(TEST_TIMEOUT, peer).await.unwrap().unwrap();
}

#[tokio::test]
async fn packet_up_actor_limit_one_sends_one_frame_per_post() {
    let endpoint = packet_up_server();
    let mut actor = PacketUpActor::start(endpoint.local_addr().unwrap(), 1024, 1, 1);
    let peer = tokio::spawn(async move {
        let (_endpoint, mut server, mut download) = open_peer(endpoint).await;
        let (_, upload) = read_post(next_request(&mut server, http::Method::POST).await).await;
        post_status(upload, http::StatusCode::OK).await;
        download
            .send_data(Bytes::from_static(b"\0\0"))
            .await
            .unwrap();
        for expected in [b"\0\x01a".as_slice(), b"\0\x01b"] {
            let (body, upload) =
                read_post(next_request(&mut server, http::Method::POST).await).await;
            assert_eq!(body, expected);
            post_status(upload, http::StatusCode::OK).await;
            download
                .send_data(Bytes::copy_from_slice(expected))
                .await
                .unwrap();
        }
        assert!(!matches!(server.accept().await, Ok(Some(_))));
    });
    for payload in [b"first".as_slice(), b"a", b"b"] {
        actor.send(payload);
    }
    for expected in [b"a", b"b"] {
        assert_eq!(
            time::timeout(TEST_TIMEOUT, actor.replies.recv())
                .await
                .unwrap()
                .unwrap(),
            expected
        );
    }
    actor.context.actor_stop.store(true, Ordering::Release);
    actor.finish().await;
    assert!(actor.replies.try_recv().is_err());
    time::timeout(TEST_TIMEOUT, peer).await.unwrap().unwrap();
}

#[test]
fn packet_up_batches_keep_complete_frames_in_fifo_order() {
    let (tx, mut rx) = mpsc::channel(4);
    for len in [3, 8, 1] {
        tx.try_send(len).unwrap();
    }
    let mut deferred = None;
    // The next frame would exceed the POST by exactly one byte.
    let batch = collect_packet_up_batch(2, &mut rx, &mut deferred, 8, 18, |len| *len);
    assert_eq!(batch.as_slice(), &[2, 3]);
    assert_eq!(deferred, Some(8));

    let batch = collect_packet_up_batch(
        deferred.take().unwrap(),
        &mut rx,
        &mut deferred,
        8,
        9,
        |len| *len,
    );
    assert_eq!(batch.as_slice(), &[8]);
    assert_eq!(deferred, None);
    assert_eq!(rx.try_recv().unwrap(), 1);
}

#[test]
fn packet_up_batch_can_exactly_fill_one_post() {
    let (tx, mut rx) = mpsc::channel(4);
    tx.try_send(3).unwrap();
    tx.try_send(1).unwrap();
    let mut deferred = None;
    let batch = collect_packet_up_batch(2, &mut rx, &mut deferred, 8, 9, |len| *len);
    assert_eq!(batch.as_slice(), &[2, 3]);
    assert_eq!(deferred, None);
    assert_eq!(rx.try_recv().unwrap(), 1);
}

#[test]
fn packet_up_scalar_mode_leaves_queue_untouched() {
    let (tx, mut rx) = mpsc::channel(2);
    tx.try_send(3).unwrap();
    let mut deferred = None;
    let batch = collect_packet_up_batch(2, &mut rx, &mut deferred, 1, 32, |len| *len);
    assert_eq!(batch.as_slice(), &[2]);
    assert_eq!(deferred, None);
    assert_eq!(rx.try_recv().unwrap(), 3);
}

#[tokio::test]
async fn cancelled_batch_drops_dequeued_work_without_polling_flush() {
    let stop = ResidentStopSignal::shared();
    let metrics = ResidentDataplaneMetrics::default();
    let work = [
        UdpQueuedPacketGuard::new(&metrics, 3),
        UdpQueuedPacketGuard::new(&metrics, 5),
    ];
    stop.store(true, Ordering::Release);
    let result = flush_udp_batch(&mut stop.listener(), Duration::from_secs(1), async {
        panic!("cancelled batch polled its upload");
    })
    .await;
    assert!(result.is_none());
    drop(work);
    assert_eq!(metrics.snapshot()["udpSessionQueuedDropped"], 2);
    assert_eq!(metrics.snapshot()["udpSessionQueuedDroppedBytes"], 8);
}

#[tokio::test]
async fn packet_up_flush_timeout_is_distinct_from_generation_stop() {
    let stop = ResidentStopSignal::shared();
    let result = flush_udp_batch(
        &mut stop.listener(),
        Duration::ZERO,
        std::future::pending::<()>(),
    )
    .await;
    assert!(result.unwrap().is_err());
}
