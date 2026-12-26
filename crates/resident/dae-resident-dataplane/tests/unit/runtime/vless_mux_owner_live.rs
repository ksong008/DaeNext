use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dae_outbound::shared_transport::mux::{
    MuxFrameDecoder, MuxFrameOptions, SESSION_STATUS_END, SESSION_STATUS_KEEP, SESSION_STATUS_NEW,
    mux_data_frame, mux_new_frame,
};
use dae_outbound::shared_transport::test_support::{self_signed_tls_identity, tls13_server_config};
use dae_resident_core::{
    RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT, ResidentRuntimeProfile, ResidentStopSignal,
    SharedResidentStopSignal,
};
use dae_resident_plan as plan;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time;

use super::vless_mux_owner::VlessMuxLogicalStream;
use super::vless_mux_owner::{
    start_vless_mux_generation_owner, start_vless_mux_generation_owner_for_test,
};
use super::*;

static NEXT_VLESS_MUX_TEST_GENERATION: AtomicU64 = AtomicU64::new(110_000);

type VlessMuxTestPayloads = Arc<Mutex<Vec<(u16, Vec<u8>)>>>;

#[derive(Clone, Copy)]
enum VlessMuxTestInjection {
    UnknownSid,
    ServerNew,
    StallRead,
}

struct VlessMuxTestServer {
    address: SocketAddr,
    tcp_connections: Arc<AtomicUsize>,
    new_sids: Arc<Mutex<Vec<u16>>>,
    payloads: VlessMuxTestPayloads,
    unknown_ends: Arc<AtomicUsize>,
    close_connections: SharedResidentStopSignal,
    stop: SharedResidentStopSignal,
    task: tokio::task::JoinHandle<()>,
}

impl VlessMuxTestServer {
    async fn start() -> Self {
        Self::start_with_injection(None).await
    }

    async fn start_with_injection(injection: Option<VlessMuxTestInjection>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let tcp_connections = Arc::new(AtomicUsize::new(0));
        let new_sids = Arc::new(Mutex::new(Vec::new()));
        let payloads = Arc::new(Mutex::new(Vec::new()));
        let unknown_ends = Arc::new(AtomicUsize::new(0));
        let injection = Arc::new(Mutex::new(injection));
        let close_connections = ResidentStopSignal::shared();
        let stop = ResidentStopSignal::shared();
        let task_stop = Arc::clone(&stop);
        let task_connections = Arc::clone(&tcp_connections);
        let task_new_sids = Arc::clone(&new_sids);
        let task_payloads = Arc::clone(&payloads);
        let task_unknown_ends = Arc::clone(&unknown_ends);
        let task_injection = Arc::clone(&injection);
        let task_close_connections = Arc::clone(&close_connections);
        let acceptor = vless_mux_test_tls_acceptor();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            let mut stop_listener = task_stop.listener();
            loop {
                tokio::select! {
                    _ = stop_listener.cancelled() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        task_connections.fetch_add(1, Ordering::Relaxed);
                        let connection_acceptor = acceptor.clone();
                        let connection_new_sids = Arc::clone(&task_new_sids);
                        let connection_payloads = Arc::clone(&task_payloads);
                        let connection_unknown_ends = Arc::clone(&task_unknown_ends);
                        let connection_injection = Arc::clone(&task_injection);
                        let connection_close = Arc::clone(&task_close_connections);
                        connections.spawn(async move {
                            let Ok(stream) = tokio_rustls::TlsAcceptor::from(connection_acceptor.clone()).accept(stream).await else {
                                return;
                            };
                            let stall = matches!(
                                *connection_injection.lock().unwrap(),
                                Some(VlessMuxTestInjection::StallRead),
                            );
                            if stall {
                                let _stream = stream;
                                std::future::pending::<()>().await;
                                return;
                            }
                            serve_vless_mux_test_connection(
                                stream,
                                connection_new_sids,
                                connection_payloads,
                                connection_unknown_ends,
                                connection_injection,
                                connection_close,
                            )
                            .await;
                        });
                    }
                    completion = connections.join_next(), if !connections.is_empty() => {
                        let _ = completion;
                    }
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Self {
            address,
            tcp_connections,
            new_sids,
            payloads,
            unknown_ends,
            close_connections,
            stop,
            task,
        }
    }

    fn close_all_connections(&self) {
        self.close_connections.store(true, Ordering::Release);
    }

    async fn stop(self) {
        self.stop.store(true, Ordering::Release);
        self.task.await.unwrap();
    }
}

async fn serve_vless_mux_test_connection(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    new_sids: Arc<Mutex<Vec<u16>>>,
    payloads: VlessMuxTestPayloads,
    unknown_ends: Arc<AtomicUsize>,
    injection: Arc<Mutex<Option<VlessMuxTestInjection>>>,
    close_connections: SharedResidentStopSignal,
) {
    let mut header = [0_u8; 19];
    if stream.read_exact(&mut header).await.is_err()
        || header[0] != 0
        || header[17] != 0
        || header[18] != 0x03
    {
        return;
    }
    if stream.write_all(&[0, 0]).await.is_err() || stream.flush().await.is_err() {
        return;
    }
    let mut decoder = MuxFrameDecoder::default();
    let mut active = HashSet::<u16>::new();
    let mut buffer = [0_u8; 4096];
    let mut close = close_connections.listener();
    loop {
        let read = tokio::select! {
            _ = close.cancelled() => {
                let _ = stream.shutdown().await;
                return;
            }
            read = stream.read(&mut buffer) => read,
        };
        let Ok(read) = read else {
            return;
        };
        if read == 0 {
            return;
        }
        let Ok(frames) = decoder.push(&buffer[..read]) else {
            return;
        };
        for frame in frames {
            let sid = u16::from_be_bytes(frame.id);
            match frame.status {
                SESSION_STATUS_NEW => {
                    active.insert(sid);
                    new_sids
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push(sid);
                    let injected = injection
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .take();
                    let injected_frame = match injected {
                        Some(VlessMuxTestInjection::UnknownSid) => {
                            mux_data_frame(u16::MAX.to_be_bytes(), b"unknown").ok()
                        }
                        Some(VlessMuxTestInjection::ServerNew) => mux_new_frame(
                            &MuxFrameOptions::new(u16::MAX.to_be_bytes(), "127.0.0.1", 80, "tcp"),
                        )
                        .ok(),
                        Some(VlessMuxTestInjection::StallRead) | None => None,
                    };
                    if let Some(injected_frame) = injected_frame
                        && (stream.write_all(&injected_frame).await.is_err()
                            || stream.flush().await.is_err())
                    {
                        return;
                    }
                }
                SESSION_STATUS_KEEP if active.contains(&sid) => {
                    payloads
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner())
                        .push((sid, frame.payload.to_vec()));
                    let Ok(response) = mux_data_frame(frame.id, &frame.payload) else {
                        return;
                    };
                    if stream.write_all(&response).await.is_err() || stream.flush().await.is_err() {
                        return;
                    }
                }
                SESSION_STATUS_END => {
                    if sid == u16::MAX {
                        unknown_ends.fetch_add(1, Ordering::Relaxed);
                    }
                    active.remove(&sid);
                }
                _ => {}
            }
        }
    }
}

fn vless_mux_test_tls_acceptor() -> std::sync::Arc<rustls::ServerConfig> {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    tls13_server_config(&identity, &[b"http/1.1".to_vec()]).unwrap()
}

fn vless_mux_test_proxy(
    address: SocketAddr,
    generation: u64,
    graph_link_hash: &str,
) -> plan::ResidentProxyBinding {
    let mut proxy = plan::ResidentProxyPlan {
        node_dns: None,
        graph_id: format!("resident-graph:{graph_link_hash}"),
        graph_link_hash: graph_link_hash.to_owned(),
        redacted_link_source: "vless://<redacted>".to_owned(),
        protocol: "vless",
        group_name: "mux-owner-test".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "mux-owner-node".to_owned(),
        server_host: address.ip().to_string(),
        server_port: address.port(),
        server_name: "localhost".to_owned(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "mux".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: dae_outbound::shared_transport::GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: plan::ResidentXhttpMode::PacketUp,
        xhttp_settings: plan::ResidentXhttpSettingsPlan::default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: "tls".to_owned(),
        allow_insecure: true,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler: plan::ResidentProxyProtocolPlan::VlessMuxTcpTls {
            key: [11; 16],
            encryption: None,
        },
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    };
    proxy.materialize_execution();
    plan::ResidentProxyBinding::resident(
        Arc::new(proxy),
        dae_runtime_control::OwnerGeneration::new(generation),
    )
    .expect("materialized VLESS mux owner test binding")
}

fn vless_mux_test_deadline(duration: Duration) -> dae_runtime_control::AbsoluteDeadline {
    dae_runtime_control::AbsoluteDeadline::from_now(Instant::now(), duration)
}

async fn stop_vless_mux_owner(stop: SharedResidentStopSignal, thread: std::thread::JoinHandle<()>) {
    let started = Instant::now();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || thread.join().unwrap())
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "VLESS Mux stop: {:?}",
        started.elapsed()
    );
}

fn assert_vless_mux_owner_released(owner: &VlessMuxGenerationOwnerHandle) {
    let metrics = owner.metrics_snapshot();
    assert_eq!(metrics["registeredKeys"], 0);
    assert_eq!(metrics["registeredPhysicalConnections"], 0);
    assert_eq!(metrics["registeredBuildTasks"], 0);
    assert_eq!(metrics["reservedPhysicalConnections"], 0);
    assert_eq!(metrics["activePhysicalConnections"], 0);
    assert_eq!(metrics["activeLogicalStreams"], 0);
    assert_eq!(metrics["currentLogicalBufferBytes"], 0);
    assert_eq!(metrics["idlePhysicalConnections"], 0);
    assert_eq!(metrics["activeBuilds"], 0);
    assert_eq!(metrics["ownerStateBytesLowerBound"], 0);
    assert_eq!(metrics["shutdownTimedOut"], false);
}

async fn write_and_read_echo(stream: &mut VlessMuxLogicalStream, payload: &[u8]) {
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut response = vec![0_u8; payload.len()];
    time::timeout(Duration::from_secs(2), stream.read_exact(&mut response))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);
}

async fn acquire_vless_mux_from_fresh_runtime(
    proxy: plan::ResidentProxyBinding,
    target: &str,
) -> Result<VlessMuxLogicalStream, String> {
    let target = target.to_owned();
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(acquire_vless_mux_logical_stream(
                proxy,
                target,
                vless_mux_test_deadline(Duration::from_secs(2)),
            ))
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_mux_stop_cancels_backpressured_physical_and_logical_tasks() {
    let server =
        VlessMuxTestServer::start_with_injection(Some(VlessMuxTestInjection::StallRead)).await;
    let generation = NEXT_VLESS_MUX_TEST_GENERATION.fetch_add(1, Ordering::Relaxed);
    let proxy = vless_mux_test_proxy(server.address, generation, "sha256:mux-stop");
    let stop = ResidentStopSignal::shared();
    let (owner, task) = dae_resident_transport::start_vless_mux_generation_owner_on(
        &tokio::runtime::Handle::current(),
        generation,
        Arc::clone(&stop),
        2,
    )
    .unwrap();
    let stream = acquire_vless_mux_from_fresh_runtime(proxy, "127.0.0.1:443")
        .await
        .unwrap();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let upload = tokio::spawn(async move {
        let payload = vec![0x5a; 64 * 1024];
        for _ in 0..1024 {
            writer.write_all(&payload).await?;
        }
        Ok::<(), std::io::Error>(())
    });
    time::sleep(Duration::from_millis(100)).await;
    assert!(
        !upload.is_finished(),
        "test must establish physical backpressure"
    );
    stop.store(true, Ordering::Release);
    time::timeout(Duration::from_millis(500), task)
        .await
        .expect("VLESS mux stop waited for a blocked network write")
        .unwrap();
    assert!(
        time::timeout(Duration::from_millis(500), upload)
            .await
            .unwrap()
            .unwrap()
            .is_err()
    );
    let mut response = [0_u8; 1];
    assert!(
        time::timeout(Duration::from_millis(500), reader.read(&mut response))
            .await
            .unwrap()
            .is_err()
    );
    drop(reader);
    assert_vless_mux_owner_released(&owner);
    server.stop().await;
}

#[test]
fn vless_mux_owner_demultiplexes_concurrent_streams_and_isolates_close_and_failure() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server = VlessMuxTestServer::start().await;
            let generation = NEXT_VLESS_MUX_TEST_GENERATION.fetch_add(1, Ordering::Relaxed);
            let proxy = vless_mux_test_proxy(server.address, generation, "sha256:mux-concurrent");
            let resources = VlessMuxOwnerResourceProfile::from_runtime_profile(
                ResidentRuntimeProfile::LowMemory,
            )
            .with_limits_for_test(2, 2, 4, 16, Duration::from_secs(2));
            let stop = ResidentStopSignal::shared();
            let (owner, owner_thread) = start_vless_mux_generation_owner_for_test(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                2,
                resources,
            )
            .unwrap();

            let mut first = acquire_vless_mux_from_fresh_runtime(proxy.clone(), "127.0.0.1:443")
                .await
                .unwrap();
            let mut second = acquire_vless_mux_from_fresh_runtime(proxy.clone(), "127.0.0.1:443")
                .await
                .unwrap();
            assert_eq!(first.physical_instance_id(), second.physical_instance_id());
            assert_ne!(first.sid(), second.sid());
            write_and_read_echo(&mut first, b"logical-a").await;
            write_and_read_echo(&mut second, b"logical-b").await;
            drop(first);
            time::timeout(Duration::from_secs(2), async {
                while owner.metrics_snapshot()["activeLogicalStreams"] != 1 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            write_and_read_echo(&mut second, b"logical-b-survives").await;

            let mut third = acquire_vless_mux_logical_stream(
                proxy.clone(),
                "127.0.0.1:443".to_owned(),
                vless_mux_test_deadline(Duration::from_secs(2)),
            )
            .await
            .unwrap();
            assert_eq!(second.physical_instance_id(), third.physical_instance_id());
            assert_ne!(second.sid(), third.sid());
            write_and_read_echo(&mut third, b"logical-c").await;
            assert_eq!(server.tcp_connections.load(Ordering::Relaxed), 1);

            server.close_all_connections();
            let mut byte = [0_u8; 1];
            let second_failure = time::timeout(Duration::from_secs(2), second.read(&mut byte))
                .await
                .unwrap();
            let third_failure = time::timeout(Duration::from_secs(2), third.read(&mut byte))
                .await
                .unwrap();
            assert!(second_failure.is_err());
            assert!(third_failure.is_err());
            let sids = server
                .new_sids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            assert_eq!(sids.len(), 3);
            assert_eq!(sids.iter().copied().collect::<HashSet<_>>().len(), 3);
            {
                let payloads = server
                    .payloads
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                assert!(payloads.iter().any(|(_, payload)| payload == b"logical-a"));
                assert!(
                    payloads
                        .iter()
                        .any(|(_, payload)| payload == b"logical-b-survives")
                );
            }

            stop_vless_mux_owner(stop, owner_thread).await;
            assert_vless_mux_owner_released(&owner);
            server.stop().await;
        });
}

#[test]
fn vless_mux_owner_rejects_unknown_sessions_and_server_new_frames() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let server =
                VlessMuxTestServer::start_with_injection(Some(VlessMuxTestInjection::UnknownSid))
                    .await;
            let generation = NEXT_VLESS_MUX_TEST_GENERATION.fetch_add(1, Ordering::Relaxed);
            let proxy = vless_mux_test_proxy(server.address, generation, "sha256:mux-unknown");
            let stop = ResidentStopSignal::shared();
            let (owner, owner_thread) = start_vless_mux_generation_owner(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                1,
            )
            .unwrap();
            let mut logical = acquire_vless_mux_logical_stream(
                proxy,
                "127.0.0.1:443".to_owned(),
                vless_mux_test_deadline(Duration::from_secs(2)),
            )
            .await
            .unwrap();
            write_and_read_echo(&mut logical, b"survivor").await;
            time::timeout(Duration::from_secs(2), async {
                while server.unknown_ends.load(Ordering::Relaxed) == 0 {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(owner.metrics_snapshot()["cumulativeUnknownSidFrames"], 1);
            drop(logical);
            stop_vless_mux_owner(stop, owner_thread).await;
            assert_vless_mux_owner_released(&owner);
            server.stop().await;

            let server =
                VlessMuxTestServer::start_with_injection(Some(VlessMuxTestInjection::ServerNew))
                    .await;
            let generation = NEXT_VLESS_MUX_TEST_GENERATION.fetch_add(1, Ordering::Relaxed);
            let proxy = vless_mux_test_proxy(server.address, generation, "sha256:mux-server-new");
            let stop = ResidentStopSignal::shared();
            let (owner, owner_thread) = start_vless_mux_generation_owner(
                generation,
                Arc::clone(&stop),
                RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                1,
            )
            .unwrap();
            let mut logical = acquire_vless_mux_logical_stream(
                proxy,
                "127.0.0.1:443".to_owned(),
                vless_mux_test_deadline(Duration::from_secs(2)),
            )
            .await
            .unwrap();
            let mut byte = [0_u8; 1];
            let failure = time::timeout(Duration::from_secs(2), logical.read(&mut byte))
                .await
                .unwrap();
            assert!(failure.is_err());
            assert_eq!(owner.metrics_snapshot()["cumulativeServerNewRejections"], 1);
            stop_vless_mux_owner(stop, owner_thread).await;
            assert_vless_mux_owner_released(&owner);
            server.stop().await;
        });
}

#[test]
fn vless_mux_owner_enforces_capacity_key_partition_idle_expiry_and_generation_cleanup() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_io()
        .enable_time()
        .build()
        .unwrap()
        .block_on(async {
            let missing_server = VlessMuxTestServer::start().await;
            let missing_generation = NEXT_VLESS_MUX_TEST_GENERATION.fetch_add(1, Ordering::Relaxed);
            let missing_proxy = vless_mux_test_proxy(
                missing_server.address,
                missing_generation,
                "sha256:mux-missing",
            );
            let missing = acquire_vless_mux_logical_stream(
                missing_proxy,
                "127.0.0.1:443".to_owned(),
                vless_mux_test_deadline(Duration::from_millis(50)),
            )
            .await
            .err()
            .expect("VLESS mux acquisition without a generation owner must fail");
            assert!(missing.contains("is unavailable"), "{missing}");
            assert_eq!(missing_server.tcp_connections.load(Ordering::Relaxed), 0);
            missing_server.stop().await;

            for cycle in 0..5_u64 {
                let server = VlessMuxTestServer::start().await;
                let generation = NEXT_VLESS_MUX_TEST_GENERATION.fetch_add(1, Ordering::Relaxed);
                let first_proxy = vless_mux_test_proxy(
                    server.address,
                    generation,
                    &format!("sha256:mux-cycle-{cycle}-a"),
                );
                let second_proxy = vless_mux_test_proxy(
                    server.address,
                    generation,
                    &format!("sha256:mux-cycle-{cycle}-b"),
                );
                let resources = VlessMuxOwnerResourceProfile::from_runtime_profile(
                    ResidentRuntimeProfile::LowMemory,
                )
                .with_limits_for_test(2, 2, 1, 8, Duration::from_millis(100));
                let stop = ResidentStopSignal::shared();
                let (owner, owner_thread) = start_vless_mux_generation_owner_for_test(
                    generation,
                    Arc::clone(&stop),
                    RESIDENT_TCP_FLOW_STACK_BYTES_DEFAULT,
                    1,
                    resources,
                )
                .unwrap();
                let mut first = acquire_vless_mux_logical_stream(
                    first_proxy.clone(),
                    "127.0.0.1:443".to_owned(),
                    vless_mux_test_deadline(Duration::from_secs(2)),
                )
                .await
                .unwrap();
                let mut second = acquire_vless_mux_logical_stream(
                    first_proxy.clone(),
                    "127.0.0.1:443".to_owned(),
                    vless_mux_test_deadline(Duration::from_secs(2)),
                )
                .await
                .unwrap();
                assert_ne!(first.physical_instance_id(), second.physical_instance_id());
                let mut partitioned = acquire_vless_mux_logical_stream(
                    second_proxy,
                    "127.0.0.1:443".to_owned(),
                    vless_mux_test_deadline(Duration::from_secs(2)),
                )
                .await
                .unwrap();
                assert_ne!(
                    first.physical_instance_id(),
                    partitioned.physical_instance_id()
                );
                write_and_read_echo(&mut first, b"first").await;
                write_and_read_echo(&mut second, b"second").await;
                write_and_read_echo(&mut partitioned, b"partitioned").await;
                drop(first);
                drop(second);
                drop(partitioned);
                time::timeout(Duration::from_secs(3), async {
                    loop {
                        let metrics = owner.metrics_snapshot();
                        if metrics["registeredKeys"] == 0
                            && metrics["activeLogicalStreams"] == 0
                            && metrics["activePhysicalConnections"] == 0
                            && metrics["reservedPhysicalConnections"] == 0
                            && metrics["cumulativeIdleExpirations"].as_u64().unwrap_or(0) >= 3
                        {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .unwrap();

                let recovered_proxy = vless_mux_test_proxy(
                    server.address,
                    generation,
                    &format!("sha256:mux-cycle-{cycle}-after-expiry"),
                );
                let mut recovered = acquire_vless_mux_logical_stream(
                    recovered_proxy,
                    "127.0.0.1:443".to_owned(),
                    vless_mux_test_deadline(Duration::from_secs(2)),
                )
                .await
                .unwrap();
                write_and_read_echo(&mut recovered, b"recovered after key expiry").await;
                drop(recovered);
                stop_vless_mux_owner(stop, owner_thread).await;
                assert_vless_mux_owner_released(&owner);
                server.stop().await;
            }
        });
}
