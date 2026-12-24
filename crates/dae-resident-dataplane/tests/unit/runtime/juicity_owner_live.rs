use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dae_outbound::juicity::{
    JUICITY_AUTHENTICATE_HEADER_LEN, seal_stream_packet_frame, write_juicity_tcp_request,
};
use dae_outbound::shared_transport::test_support::{
    boring_quic_server_config, self_signed_tls_identity,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;
use tokio::time;

use super::tcp::{QuicEndpointCallerClass, quic_endpoint_metrics_snapshot};
use super::udp::exercise_juicity_udp_stream_session;
use super::*;

const TEST_UUID: &str = "01234567-89ab-cdef-0123-456789abcdef";
const TEST_PASSWORD: &str = "juicity-owner-test-secret";
const TEST_TCP_TARGET: &str = "192.0.2.10:80";
const TEST_UDP_TARGET: &str = "192.0.2.20:5353";

#[derive(Default)]
struct JuicityServerObservation {
    connections: AtomicUsize,
    authentications: AtomicUsize,
    tcp_streams: AtomicUsize,
    udp_streams: AtomicUsize,
    udp_packets: AtomicUsize,
    udp_packets_before_first_response: AtomicUsize,
    last_connection_id: AtomicU64,
    current_connection: Mutex<Option<quinn::Connection>>,
}

struct JuicityTestServer {
    addr: SocketAddr,
    observation: Arc<JuicityServerObservation>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl JuicityTestServer {
    async fn start() -> Self {
        Self::start_with_response_policy(false, 1, false).await
    }

    async fn start_rejecting_auth() -> Self {
        Self::start_with_response_policy(true, 1, false).await
    }

    async fn start_buffering_udp_responses(batch_size: usize, reverse_batch: bool) -> Self {
        assert!(batch_size > 0);
        Self::start_with_response_policy(false, batch_size, reverse_batch).await
    }

    async fn start_with_response_policy(
        reject_auth: bool,
        udp_response_batch_size: usize,
        reverse_udp_response_batch: bool,
    ) -> Self {
        let endpoint = dae_outbound::shared_transport::test_support::boring_quic_server_endpoint(
            juicity_server_config(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        )
        .unwrap();
        let addr = endpoint.local_addr().unwrap();
        let observation = Arc::new(JuicityServerObservation::default());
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
                                run_juicity_server_connection(
                                    connection,
                                    observation,
                                    reject_auth,
                                    udp_response_batch_size,
                                    reverse_udp_response_batch,
                                )
                                .await;
                            }
                        });
                    }
                }
            }
            endpoint.close(0_u32.into(), b"juicity test server stopped");
            endpoint.wait_idle().await;
        });
        Self {
            addr,
            observation,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn close_current(&self) {
        if let Some(connection) = self
            .observation
            .current_connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            connection.close(0_u32.into(), b"juicity test remote close");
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
}

async fn run_juicity_server_connection(
    connection: quinn::Connection,
    observation: Arc<JuicityServerObservation>,
    reject_auth: bool,
    udp_response_batch_size: usize,
    reverse_udp_response_batch: bool,
) {
    let mut stream_tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            stream = connection.accept_uni() => match stream {
                Ok(mut stream) => {
                    let observation = Arc::clone(&observation);
                    let connection = connection.clone();
                    stream_tasks.spawn(async move {
                        let mut auth = [0_u8; JUICITY_AUTHENTICATE_HEADER_LEN];
                        if stream.read_exact(&mut auth).await.is_ok()
                            && auth[..2] == [0x00, 0x00]
                        {
                            observation.authentications.fetch_add(1, Ordering::Relaxed);
                            if reject_auth {
                                connection.close(0x100_u32.into(), b"juicity auth rejected");
                            } else {
                                std::future::pending::<()>().await;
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
                        handle_juicity_bidirectional_stream(
                            send,
                            recv,
                            observation,
                            udp_response_batch_size,
                            reverse_udp_response_batch,
                        )
                        .await;
                    });
                }
                Err(_) => break,
            },
            _ = connection.closed() => break,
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

async fn handle_juicity_bidirectional_stream(
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    observation: Arc<JuicityServerObservation>,
    udp_response_batch_size: usize,
    reverse_udp_response_batch: bool,
) {
    let Ok(network) = recv.read_u8().await else {
        return;
    };
    match network {
        1 => {
            if read_juicity_address(&mut recv).await.is_err() {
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
        3 => {
            if read_juicity_address(&mut recv).await.is_err() {
                return;
            }
            observation.udp_streams.fetch_add(1, Ordering::Relaxed);
            let mut pending_responses = Vec::with_capacity(udp_response_batch_size);
            loop {
                let Ok(metadata) = read_juicity_address(&mut recv).await else {
                    break;
                };
                let Ok(payload_len) = recv.read_u16().await else {
                    break;
                };
                let mut payload = vec![0_u8; payload_len as usize];
                if recv.read_exact(&mut payload).await.is_err() {
                    break;
                }
                let observed = observation.udp_packets.fetch_add(1, Ordering::Relaxed) + 1;
                pending_responses.push((metadata, payload));
                if pending_responses.len() < udp_response_batch_size {
                    continue;
                }
                let _ = observation
                    .udp_packets_before_first_response
                    .compare_exchange(0, observed, Ordering::Relaxed, Ordering::Relaxed);
                if !write_juicity_udp_response_batch(
                    &mut send,
                    &mut pending_responses,
                    reverse_udp_response_batch,
                )
                .await
                {
                    break;
                }
            }
        }
        _ => {}
    }
}

async fn write_juicity_udp_response_batch(
    send: &mut quinn::SendStream,
    pending: &mut Vec<(Vec<u8>, Vec<u8>)>,
    reverse: bool,
) -> bool {
    if reverse {
        pending.reverse();
    }
    for (metadata, payload) in pending.drain(..) {
        if send.write_all(&metadata).await.is_err()
            || send
                .write_all(&(payload.len() as u16).to_be_bytes())
                .await
                .is_err()
            || send.write_all(&payload).await.is_err()
        {
            return false;
        }
    }
    send.flush().await.is_ok()
}

async fn read_juicity_address(reader: &mut (impl AsyncRead + Unpin)) -> std::io::Result<Vec<u8>> {
    let atyp = reader.read_u8().await?;
    let mut encoded = vec![atyp];
    let remaining = match atyp {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let domain_len = reader.read_u8().await?;
            encoded.push(domain_len);
            domain_len as usize + 2
        }
        _ => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "invalid Juicity address type",
            ));
        }
    };
    let start = encoded.len();
    encoded.resize(start + remaining, 0);
    reader.read_exact(&mut encoded[start..]).await?;
    Ok(encoded)
}

fn juicity_server_config() -> quinn::ServerConfig {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    boring_quic_server_config(
        &identity,
        &[b"h3".to_vec()],
        Arc::new(quinn::TransportConfig::default()),
    )
    .unwrap()
}

fn juicity_proxy(addr: SocketAddr, generation: u64) -> plan::ResidentProxyBinding {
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
        "juicity-owner-test".to_owned(),
        "juicity-owner-node".to_owned(),
        format!(
            "juicity://{TEST_UUID}:{TEST_PASSWORD}@{}:{}?allow_insecure=1&sni=localhost#owner-test",
            addr.ip(),
            addr.port(),
        ),
    )
    .unwrap();
    proxy.materialize_execution();
    plan::ResidentProxyBinding::resident(
        Arc::new(proxy),
        dae_runtime_control::OwnerGeneration::new(generation),
    )
    .expect("materialized Juicity owner test binding")
}

fn juicity_owner_deadline() -> dae_runtime_control::AbsoluteDeadline {
    dae_runtime_control::AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(2))
}

async fn open_juicity_echo_stream(lease: &JuicityTransportLease, payload: [u8; 4]) -> [u8; 4] {
    let (mut send, mut recv) = lease.open_stream(juicity_owner_deadline()).await.unwrap();
    write_juicity_tcp_request(&mut send, TEST_TCP_TARGET, &payload)
        .await
        .unwrap();
    let mut echoed = [0_u8; 4];
    recv.read_exact(&mut echoed).await.unwrap();
    echoed
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    time::timeout(Duration::from_secs(3), async {
        while !predicate() {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Juicity owner integration state reached before timeout");
}

async fn stop_juicity_owner_registry(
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
        "Juicity stop: {:?}",
        started.elapsed()
    );
    started.elapsed()
}

fn assert_juicity_owner_resources_released(registry: &JuicityOwnerRegistryHandle, generation: u64) {
    let owner = registry.metrics_snapshot();
    assert_eq!(owner["activePools"], 0);
    assert_eq!(owner["activePhysicalOwners"], 0);
    assert_eq!(owner["activeBuilds"], 0);
    assert_eq!(owner["activeLogicalLeases"], 0);
    assert_eq!(owner["activeWaiters"], 0);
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

#[path = "juicity_owner_live/stream_packet.rs"]
mod stream_packet;

#[path = "juicity_owner_live/lifecycle.rs"]
mod lifecycle;
#[path = "juicity_owner_live/sessions.rs"]
mod sessions;
