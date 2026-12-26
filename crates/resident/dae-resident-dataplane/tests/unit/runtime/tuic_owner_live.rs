use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dae_outbound::shared_transport::test_support::{
    boring_quic_server_config, self_signed_tls_identity,
};
use dae_outbound::tuic::{
    TUIC_MAX_UDP_STREAM_FRAME_LEN, TuicUdpPacket, TuicUdpRelayMode, decode_tuic_udp_packet,
    decode_tuic_udp_stream_packet, encode_tuic_udp_packet, encode_tuic_udp_stream_packet,
    write_tuic_connect_request,
};
use tokio::io::AsyncWriteExt;
use tokio::sync::oneshot;
use tokio::time;

use super::tcp::{QuicEndpointCallerClass, quic_endpoint_metrics_snapshot};
use super::*;

const TEST_UUID: &str = "01234567-89ab-cdef-0123-456789abcdef";
const TEST_PASSWORD: &str = "tuic-owner-test-secret";
const TEST_TCP_TARGET: &str = "192.0.2.10:80";
const TEST_UDP_TARGET: &str = "192.0.2.20:5353";

#[derive(Default)]
struct TuicServerObservation {
    connections: AtomicUsize,
    authentications: AtomicUsize,
    tcp_streams: AtomicUsize,
    udp_packets: AtomicUsize,
    udp_stream_packets: AtomicUsize,
    dissociations: AtomicUsize,
    heartbeats: AtomicUsize,
    last_connection_id: AtomicU64,
    current_connection: Mutex<Option<quinn::Connection>>,
}

struct TuicTestServer {
    addr: SocketAddr,
    observation: Arc<TuicServerObservation>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TuicTestServer {
    async fn start() -> Self {
        let endpoint = dae_outbound::shared_transport::test_support::boring_quic_server_endpoint(
            tuic_server_config(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let observation = Arc::new(TuicServerObservation::default());
        let task_observation = Arc::clone(&observation);
        let (shutdown, mut shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    incoming = endpoint.accept() => {
                        let Some(incoming) = incoming else {
                            break;
                        };
                        let observation = Arc::clone(&task_observation);
                        tokio::spawn(async move {
                            if let Ok(connection) = incoming.await {
                                observation.connections.fetch_add(1, Ordering::Relaxed);
                                observation.last_connection_id.store(
                                    connection.stable_id() as u64,
                                    Ordering::Relaxed,
                                );
                                *observation.current_connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                    Some(connection.clone());
                                run_tuic_server_connection(connection, observation).await;
                            }
                        });
                    }
                }
            }
            endpoint.close(0_u32.into(), b"tuic test server stopped");
            endpoint.wait_idle().await;
        });
        Self {
            addr,
            observation,
            shutdown: Some(shutdown),
            task,
        }
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        time::timeout(Duration::from_secs(2), &mut self.task)
            .await
            .unwrap()
            .unwrap();
    }

    fn close_current(&self) {
        if let Some(connection) = self
            .observation
            .current_connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            connection.close(0_u32.into(), b"tuic test remote close");
        }
    }
}

async fn run_tuic_server_connection(
    connection: quinn::Connection,
    observation: Arc<TuicServerObservation>,
) {
    let mut stream_tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            stream = connection.accept_uni() => match stream {
                Ok(mut stream) => {
                    let observation = Arc::clone(&observation);
                    let response_connection = connection.clone();
                    stream_tasks.spawn(async move {
                        if let Ok(frame) = stream.read_to_end(TUIC_MAX_UDP_STREAM_FRAME_LEN).await {
                            match frame.as_slice() {
                                [0x05, 0x00, ..] if frame.len() == 50 => {
                                    observation.authentications.fetch_add(1, Ordering::Relaxed);
                                }
                                [0x05, 0x03, _, _] => {
                                    observation.dissociations.fetch_add(1, Ordering::Relaxed);
                                }
                                [0x05, 0x02, ..] => {
                                    if let Ok(packet) = decode_tuic_udp_stream_packet(&frame) {
                                        observation.udp_stream_packets.fetch_add(1, Ordering::Relaxed);
                                        if let Some(target) = packet.target()
                                            && let Ok(response) = TuicUdpPacket::new(
                                                packet.association_id(),
                                                packet.packet_id(),
                                                target,
                                                packet.payload(),
                                            )
                                            && let Ok(response) = encode_tuic_udp_stream_packet(&response)
                                            && let Ok(mut response_stream) = response_connection.open_uni().await
                                            && response_stream.write_all(&response).await.is_ok()
                                        {
                                            let _ = response_stream.finish();
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                    });
                }
                Err(_) => break,
            },
            stream = connection.accept_bi() => match stream {
                Ok((send, recv)) => {
                    let observation = Arc::clone(&observation);
                    stream_tasks.spawn(async move {
                        handle_tuic_tcp_stream(send, recv, observation).await;
                    });
                }
                Err(_) => break,
            },
            datagram = connection.read_datagram() => match datagram {
                Ok(datagram) if datagram.as_ref() == [0x05, 0x04] => {
                    observation.heartbeats.fetch_add(1, Ordering::Relaxed);
                }
                Ok(datagram) => {
                    if let Ok(packet) = decode_tuic_udp_packet(&datagram) {
                        observation.udp_packets.fetch_add(1, Ordering::Relaxed);
                        if let Some(target) = packet.target()
                            && let Ok(response) = TuicUdpPacket::new(
                                packet.association_id(),
                                packet.packet_id(),
                                target,
                                packet.payload(),
                            )
                            && let Ok(response) = encode_tuic_udp_packet(&response)
                        {
                            let _ = connection.send_datagram(response.into());
                        }
                    }
                }
                Err(_) => break,
            },
            completed = stream_tasks.join_next(), if !stream_tasks.is_empty() => {
                if completed.is_none() {
                    break;
                }
            }
        }
    }
    stream_tasks.abort_all();
    while stream_tasks.join_next().await.is_some() {}
}

async fn handle_tuic_tcp_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    observation: Arc<TuicServerObservation>,
) {
    let mut request = [0_u8; 9];
    if recv.read_exact(&mut request).await.is_err()
        || request[..2] != [0x05, 0x01]
        || request[2] != 0x01
    {
        return;
    }
    let mut payload = [0_u8; 4];
    if recv.read_exact(&mut payload).await.is_err() {
        return;
    }
    observation.tcp_streams.fetch_add(1, Ordering::Relaxed);
    if send.write_all(&payload).await.is_ok() {
        let _ = send.finish();
    }
}

fn tuic_server_config() -> quinn::ServerConfig {
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(64 * 1024));
    transport.datagram_send_buffer_size(64 * 1024);
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    boring_quic_server_config(&identity, &[b"h3".to_vec()], Arc::new(transport)).unwrap()
}

fn tuic_proxy(addr: SocketAddr, generation: u64) -> plan::ResidentProxyBinding {
    tuic_proxy_with_mode(addr, generation, TuicUdpRelayMode::Native)
}

fn tuic_proxy_with_mode(
    addr: SocketAddr,
    generation: u64,
    udp_relay_mode: TuicUdpRelayMode,
) -> plan::ResidentProxyBinding {
    let config = dae_config::Config {
        global: dae_config::Global::default(),
        subscription: Vec::new(),
        link_dns: Default::default(),
        node: Vec::new(),
        group: Vec::new(),
        routing: dae_config::Routing::default(),
        dns: dae_config::Dns::default(),
    };
    let mut proxy = plan::build_resident_proxy_plan_for_node(
        &config,
        "tuic-owner-test".to_owned(),
        "tuic-owner-node".to_owned(),
        format!(
            "tuic://{TEST_UUID}:{TEST_PASSWORD}@{}:{}?allow_insecure=1&alpn=h3&congestion_control=bbr&udp_relay_mode={}#owner-test",
            addr.ip(),
            addr.port(),
            udp_relay_mode.as_str(),
        ),
    )
    .unwrap();
    proxy.materialize_execution();
    plan::ResidentProxyBinding::resident(
        Arc::new(proxy),
        dae_runtime_control::OwnerGeneration::new(generation),
    )
    .expect("materialized TUIC owner test binding")
}

async fn open_tuic_echo_stream(lease: &TuicTransportLease, payload: [u8; 4]) -> [u8; 4] {
    let (mut send, mut recv) = lease.connection().open_bi().await.unwrap();
    write_tuic_connect_request(&mut send, TEST_TCP_TARGET)
        .await
        .unwrap();
    send.write_all(&payload).await.unwrap();
    send.flush().await.unwrap();
    let mut echoed = [0_u8; 4];
    recv.read_exact(&mut echoed).await.unwrap();
    echoed
}

async fn exchange_tuic_udp(
    association: &mut TuicUdpAssociationLease,
    packet_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let packet = TuicUdpPacket::new(
        association.association_id(),
        packet_id,
        TEST_UDP_TARGET,
        payload,
    )
    .unwrap();
    match association.udp_relay_mode() {
        TuicUdpRelayMode::Native => association
            .connection()
            .send_datagram(encode_tuic_udp_packet(&packet).unwrap().into())
            .unwrap(),
        TuicUdpRelayMode::Quic => {
            let mut stream = association.connection().open_uni().await.unwrap();
            stream
                .write_all(&encode_tuic_udp_stream_packet(&packet).unwrap())
                .await
                .unwrap();
            stream.finish().unwrap();
        }
    }
    association
        .receive_until(Some(Instant::now() + Duration::from_secs(1)))
        .await
        .unwrap()
        .unwrap()
        .into_payload()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_complete_packet_executor_does_not_exhaust_fragment_leases() {
    for mode in [TuicUdpRelayMode::Native, TuicUdpRelayMode::Quic] {
        let server = TuicTestServer::start().await;
        let generation = 81;
        let proxy = tuic_proxy_with_mode(server.addr, generation, mode);
        let stop = ResidentStopSignal::shared();
        let (registry, owner_thread) =
            start_tuic_owner_registry(generation, Arc::clone(&stop), 2 * 1024 * 1024).unwrap();
        let target = TEST_UDP_TARGET.parse().unwrap();
        let mut executor = udp::UdpSessionExecutor::new_with_transport_owner(
            proxy.clone(),
            target,
            None,
            Some(registry.clone()),
            None,
            None,
        );
        for index in 0_u32..2048 {
            let payload = index.to_be_bytes();
            let (_, mut response) = executor
                .execute_proxy_packet(&proxy, target, &payload)
                .await
                .unwrap();
            if !response.reply_forwarded {
                response = executor
                    .wait_response_with_timeout(
                        Duration::from_secs(2),
                        "TUIC sustained complete packet",
                    )
                    .await
                    .unwrap()
                    .1;
            }
            let expected = response.fixed_target_expectation(target);
            assert_eq!(
                response
                    .take_fixed_target_payload(expected)
                    .into_payload()
                    .unwrap(),
                payload
            );
        }
        drop(executor);
        assert!(
            stop_tuic_owner_registry(stop, owner_thread).await
                < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
        );
        assert_tuic_owner_resources_released(&registry, generation);
        server.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_owner_quic_stream_mode_relays_packets_on_unidirectional_streams() {
    let server = TuicTestServer::start().await;
    let generation = 78;
    let proxy = tuic_proxy_with_mode(server.addr, generation, TuicUdpRelayMode::Quic);
    let stop = ResidentStopSignal::shared();
    let (registry, owner_thread) =
        start_tuic_owner_registry(generation, Arc::clone(&stop), 2 * 1024 * 1024).unwrap();

    let lease = registry
        .acquire(
            proxy,
            QuicEndpointCallerClass::UdpData,
            tuic_owner_deadline(),
        )
        .await
        .unwrap();
    assert_eq!(lease.udp_relay_mode(), TuicUdpRelayMode::Quic);
    let mut association = lease.open_udp_association().unwrap();
    assert_eq!(
        exchange_tuic_udp(&mut association, 41, b"stream-a").await,
        b"stream-a"
    );
    assert_eq!(
        exchange_tuic_udp(&mut association, 42, b"stream-b").await,
        b"stream-b"
    );
    wait_until(|| {
        server
            .observation
            .udp_stream_packets
            .load(Ordering::Relaxed)
            == 2
    })
    .await;
    let metrics = registry.metrics_snapshot();
    assert_eq!(metrics["cumulativeUdpStreamPackets"], 2);
    assert_eq!(metrics["cumulativeUdpDatagrams"], 0);
    assert_eq!(metrics["malformedUdpStreams"], 0);

    drop(association);
    assert!(
        stop_tuic_owner_registry(stop, owner_thread).await < RESIDENT_RUNTIME_RESOURCE_DRAIN_GRACE
    );
    assert_tuic_owner_resources_released(&registry, generation);
    server.stop().await;
}

fn tuic_owner_deadline() -> dae_runtime_control::AbsoluteDeadline {
    dae_runtime_control::AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(2))
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    time::timeout(Duration::from_secs(3), async {
        while !predicate() {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("TUIC owner integration state reached before timeout");
}

async fn stop_tuic_owner_registry(
    stop: SharedResidentStopSignal,
    owner_thread: std::thread::JoinHandle<()>,
) -> Duration {
    let started = Instant::now();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || owner_thread.join().unwrap())
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "TUIC stop: {:?}",
        started.elapsed()
    );
    started.elapsed()
}

fn assert_tuic_owner_resources_released(registry: &TuicOwnerRegistryHandle, generation: u64) {
    let owner = registry.metrics_snapshot();
    assert_eq!(owner["registeredKeys"], 0);
    assert_eq!(owner["activeOwners"], 0);
    assert_eq!(owner["activeLogicalLeases"], 0);
    assert_eq!(owner["activeUdpAssociations"], 0);
    assert_eq!(owner["currentUdpQueuedBytes"], 0);
    assert_eq!(owner["activeAssociationQuarantine"], 0);
    assert_eq!(owner["registryOwnershipReleased"], true);
    assert_eq!(
        owner["endpointDrain"]["completed"],
        owner["endpointDrain"]["requested"]
    );
    assert_eq!(owner["endpointDrain"]["timedOut"], 0);
    assert_eq!(owner["shutdownTimedOut"], false);
    let endpoint = quic_endpoint_metrics_snapshot(generation);
    assert_eq!(endpoint["liveStates"]["total"], 0);
    assert_eq!(endpoint["endpointDriverTasks"]["live"], 0);
    assert_eq!(endpoint["chargedBytes"]["total"], 0);
}

#[path = "tuic_owner_live/lifecycle.rs"]
mod lifecycle;
#[path = "tuic_owner_live/sessions.rs"]
mod sessions;
