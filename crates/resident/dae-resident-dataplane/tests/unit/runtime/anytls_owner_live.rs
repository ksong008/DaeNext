use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dae_outbound::anytls::{AnyTlsPaddingScheme, contract as anytls_contract, link as anytls_link};
use dae_outbound::shared_transport::test_support::{self_signed_tls_identity, tls13_server_config};
use dae_outbound::socks5::Socks5Address;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};
use tokio::time;

use super::anytls_owner::start_anytls_owner_registry_with_resources;
use super::*;

const TEST_AUTH: &str = "anytls-owner-test-secret";
const TEST_TARGET: &str = "192.0.2.10:443";

#[derive(Default)]
struct AnyTlsServerObservation {
    connections: AtomicUsize,
    authentications: AtomicUsize,
    invalid_authentications: AtomicUsize,
    heartbeats: AtomicUsize,
    logical_settings: Mutex<Vec<(u64, u32)>>,
    logical_setting_payloads: Mutex<Vec<Vec<u8>>>,
    logical_application_payloads: Mutex<Vec<(u64, u32, Vec<u8>)>>,
    connection_senders: Mutex<HashMap<u64, mpsc::UnboundedSender<AnyTlsServerCommand>>>,
    latest_connection_id: AtomicU64,
}

enum AnyTlsServerCommand {
    Frame {
        cmd: u8,
        sid: u32,
        data: Vec<u8>,
    },
    SetReadPaused {
        paused: bool,
        applied: oneshot::Sender<()>,
    },
    Close,
}

impl AnyTlsServerObservation {
    fn inject_latest_frame(&self, cmd: u8, sid: u32, data: &[u8]) {
        let connection_id = self.latest_connection_id.load(Ordering::Acquire);
        let sender = self
            .connection_senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&connection_id)
            .cloned()
            .expect("AnyTLS test connection sender is registered");
        sender
            .send(AnyTlsServerCommand::Frame {
                cmd,
                sid,
                data: data.to_vec(),
            })
            .unwrap();
    }

    fn close_latest_connection(&self) {
        let connection_id = self.latest_connection_id.load(Ordering::Acquire);
        let sender = self
            .connection_senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&connection_id)
            .cloned()
            .expect("AnyTLS test connection sender is registered");
        sender.send(AnyTlsServerCommand::Close).unwrap();
    }

    async fn set_latest_read_paused(&self, paused: bool) {
        let connection_id = self.latest_connection_id.load(Ordering::Acquire);
        let sender = self
            .connection_senders
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&connection_id)
            .cloned()
            .expect("AnyTLS test connection sender is registered");
        let (applied, observed) = oneshot::channel();
        sender
            .send(AnyTlsServerCommand::SetReadPaused { paused, applied })
            .unwrap();
        observed.await.unwrap();
    }
}

struct AnyTlsTestServer {
    addr: SocketAddr,
    observation: Arc<AnyTlsServerObservation>,
    respond_to_heartbeats: Arc<AtomicBool>,
    shutdown: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AnyTlsTestSynackPolicy {
    AfterTarget,
    AfterFirstPayloadWithEarlyResponse,
}

impl AnyTlsTestServer {
    async fn start(respond_to_heartbeats: bool) -> Self {
        Self::start_with_synack_policy(respond_to_heartbeats, AnyTlsTestSynackPolicy::AfterTarget)
            .await
    }

    async fn start_with_synack_policy(
        respond_to_heartbeats: bool,
        synack_policy: AnyTlsTestSynackPolicy,
    ) -> Self {
        let listener =
            tokio::net::TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
                .await
                .unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = anytls_test_tls_acceptor();
        let observation = Arc::new(AnyTlsServerObservation::default());
        let respond_to_heartbeats = Arc::new(AtomicBool::new(respond_to_heartbeats));
        let task_observation = Arc::clone(&observation);
        let task_heartbeat_policy = Arc::clone(&respond_to_heartbeats);
        let (shutdown, mut shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else {
                            break;
                        };
                        let acceptor = acceptor.clone();
                        let observation = Arc::clone(&task_observation);
                        let respond_to_heartbeats = Arc::clone(&task_heartbeat_policy);
                        connections.spawn(async move {
                            let Ok(stream) = tokio_rustls::TlsAcceptor::from(acceptor.clone()).accept(stream).await else {
                                return;
                            };
                            run_anytls_test_connection(
                                stream,
                                observation,
                                respond_to_heartbeats,
                                synack_policy,
                            )
                            .await;
                        });
                    }
                    completion = connections.join_next(), if !connections.is_empty() => {
                        let _ = completion;
                    }
                }
            }
            let senders = task_observation
                .connection_senders
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .drain()
                .map(|(_, sender)| sender)
                .collect::<Vec<_>>();
            for sender in senders {
                let _ = sender.send(AnyTlsServerCommand::Close);
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
        });
        Self {
            addr,
            observation,
            respond_to_heartbeats,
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
}

struct AnyTlsTestFrame {
    cmd: u8,
    sid: u32,
    data: Vec<u8>,
}

#[derive(Default)]
struct AnyTlsTestStreamState {
    target: Option<String>,
    application_writes: usize,
    synack_sent: bool,
}

async fn run_anytls_test_connection<S>(
    mut stream: S,
    observation: Arc<AnyTlsServerObservation>,
    respond_to_heartbeats: Arc<AtomicBool>,
    synack_policy: AnyTlsTestSynackPolicy,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let connection_id = observation.connections.fetch_add(1, Ordering::AcqRel) as u64 + 1;
    observation
        .latest_connection_id
        .store(connection_id, Ordering::Release);
    let mut auth = vec![0_u8; anytls_link::handshake_auth_bytes(TEST_AUTH).len()];
    if stream.read_exact(&mut auth).await.is_err() {
        return;
    }
    if auth == anytls_link::handshake_auth_bytes(TEST_AUTH) {
        observation.authentications.fetch_add(1, Ordering::Relaxed);
    } else {
        observation
            .invalid_authentications
            .fetch_add(1, Ordering::Relaxed);
        return;
    }

    let (command_sender, mut commands) = mpsc::unbounded_channel();
    observation
        .connection_senders
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(connection_id, command_sender);
    let mut logical = HashMap::<u32, AnyTlsTestStreamState>::new();
    let mut read_paused = false;
    loop {
        tokio::select! {
            command = commands.recv() => match command {
                Some(AnyTlsServerCommand::Frame { cmd, sid, data }) => {
                    if write_anytls_test_frame(&mut stream, cmd, sid, &data).await.is_err() {
                        break;
                    }
                }
                Some(AnyTlsServerCommand::SetReadPaused { paused, applied }) => {
                    read_paused = paused;
                    let _ = applied.send(());
                }
                Some(AnyTlsServerCommand::Close) | None => break,
            },
            frame = read_anytls_test_frame(&mut stream), if !read_paused => {
                let Ok(frame) = frame else {
                    break;
                };
                match frame.cmd {
                    anytls_contract::CMD_SETTINGS => {
                        observation
                            .logical_settings
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push((connection_id, frame.sid));
                        observation
                            .logical_setting_payloads
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .push(frame.data.clone());
                        logical.entry(frame.sid).or_default();
                    }
                    anytls_contract::CMD_SYN => {
                        logical.entry(frame.sid).or_default();
                    }
                    anytls_contract::CMD_PSH => {
                        let state = logical.entry(frame.sid).or_default();
                        if state.target.is_none() {
                            let target = Socks5Address::decode(&frame.data)
                                .map(|(target, _)| target.authority())
                                .unwrap_or_default();
                            let delay_synack = synack_policy
                                == AnyTlsTestSynackPolicy::AfterFirstPayloadWithEarlyResponse
                                && target.starts_with(anytls_contract::UDP_MAGIC_DOMAIN);
                            state.target = Some(target);
                            if !delay_synack {
                                if write_anytls_test_frame(
                                    &mut stream,
                                    anytls_contract::CMD_SYNACK,
                                    frame.sid,
                                    &[],
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                state.synack_sent = true;
                            }
                        } else {
                            let response = anytls_test_application_response(state, &frame.data);
                            observation
                                .logical_application_payloads
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .push((connection_id, frame.sid, frame.data.clone()));
                            state.application_writes = state.application_writes.saturating_add(1);
                            if write_anytls_test_frame(
                                &mut stream,
                                anytls_contract::CMD_PSH,
                                frame.sid,
                                &response,
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                            if !state.synack_sent {
                                if write_anytls_test_frame(
                                    &mut stream,
                                    anytls_contract::CMD_SYNACK,
                                    frame.sid,
                                    &[],
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                state.synack_sent = true;
                            }
                        }
                    }
                    anytls_contract::CMD_FIN => {
                        logical.remove(&frame.sid);
                    }
                    anytls_contract::CMD_HEART_REQUEST => {
                        observation.heartbeats.fetch_add(1, Ordering::Relaxed);
                        if respond_to_heartbeats.load(Ordering::Acquire)
                            && write_anytls_test_frame(
                                &mut stream,
                                anytls_contract::CMD_HEART_RESPONSE,
                                frame.sid,
                                &[],
                            )
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                    anytls_contract::CMD_HEART_RESPONSE
                    | anytls_contract::CMD_WASTE
                    | anytls_contract::CMD_SERVER_SETTINGS
                    | anytls_contract::CMD_UPDATE_PADDING => {}
                    _ => {}
                }
            }
        }
    }
    observation
        .connection_senders
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .remove(&connection_id);
    let _ = stream.shutdown().await;
}

fn anytls_test_application_response(state: &AnyTlsTestStreamState, data: &[u8]) -> Vec<u8> {
    let is_udp = state
        .target
        .as_deref()
        .is_some_and(|target| target.starts_with(anytls_contract::UDP_MAGIC_DOMAIN));
    if !is_udp {
        return data.to_vec();
    }
    let decoded = if state.application_writes == 0 {
        dae_outbound::anytls::decode_packet_first_write(data)
    } else {
        dae_outbound::anytls::decode_packet_next_write(data)
    };
    decoded
        .ok()
        .and_then(|packet| anytls_link::packet_next_write(&packet.payload).ok())
        .unwrap_or_default()
}

async fn read_anytls_test_frame(
    stream: &mut (impl AsyncRead + Unpin),
) -> Result<AnyTlsTestFrame, String> {
    let mut header = [0_u8; anytls_contract::HEADER_OVERHEAD_SIZE];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|error| format!("read AnyTLS test header: {error}"))?;
    let len = u16::from_be_bytes([header[5], header[6]]) as usize;
    let mut data = vec![0_u8; len];
    stream
        .read_exact(&mut data)
        .await
        .map_err(|error| format!("read AnyTLS test data: {error}"))?;
    Ok(AnyTlsTestFrame {
        cmd: header[0],
        sid: u32::from_be_bytes([header[1], header[2], header[3], header[4]]),
        data,
    })
}

async fn write_anytls_test_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    cmd: u8,
    sid: u32,
    data: &[u8],
) -> Result<(), String> {
    let frame = anytls_link::frame(cmd, sid, data)
        .map_err(|error| format!("build AnyTLS test frame: {error}"))?;
    stream
        .write_all(&frame)
        .await
        .map_err(|error| format!("write AnyTLS test frame: {error}"))
}

fn anytls_test_tls_acceptor() -> std::sync::Arc<rustls::ServerConfig> {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    tls13_server_config(&identity, &[b"http/1.1".to_vec()]).unwrap()
}

fn anytls_proxy(addr: SocketAddr, generation: u64) -> plan::ResidentProxyBinding {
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
        "anytls-owner-test".to_owned(),
        "anytls-owner-node".to_owned(),
        format!(
            "anytls://{TEST_AUTH}@{}:{}?insecure=1&peer=localhost#owner-test",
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
    .expect("materialized AnyTLS owner test binding")
}

fn anytls_owner_resources(
    idle_timeout: Duration,
    probe_threshold: Duration,
    probe_timeout: Duration,
) -> AnyTlsOwnerResourceProfile {
    AnyTlsOwnerResourceProfile::from_runtime_profile(ResidentRuntimeProfile::LowMemory)
        .with_idle_policy_for_test(idle_timeout, probe_threshold, probe_timeout)
}

fn anytls_owner_deadline() -> dae_runtime_control::AbsoluteDeadline {
    dae_runtime_control::AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(2))
}

async fn acquire_from_fresh_runtime(
    registry: AnyTlsOwnerRegistryHandle,
    proxy: plan::ResidentProxyBinding,
) -> AnyTlsLogicalStreamLease {
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap()
            .block_on(registry.acquire(proxy, TEST_TARGET.to_owned(), anytls_owner_deadline()))
    })
    .await
    .unwrap()
    .unwrap()
}

async fn assert_echo(lease: &mut AnyTlsLogicalStreamLease, payload: &[u8]) {
    lease.write_all(payload).await.unwrap();
    let mut echoed = vec![0_u8; payload.len()];
    lease.read_exact(&mut echoed).await.unwrap();
    assert_eq!(echoed, payload);
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    time::timeout(Duration::from_secs(3), async {
        while !predicate() {
            time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("AnyTLS owner integration state reached before timeout");
}

async fn stop_anytls_owner_registry(
    stop: SharedResidentStopSignal,
    owner_thread: std::thread::JoinHandle<()>,
) {
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || owner_thread.join().unwrap())
        .await
        .unwrap();
}

fn assert_anytls_owner_resources_released(registry: &AnyTlsOwnerRegistryHandle) {
    let owner = registry.metrics_snapshot();
    assert_eq!(owner["registeredKeys"], 0);
    assert_eq!(owner["registeredPhysicalSessions"], 0);
    assert_eq!(owner["activePhysicalSessions"], 0);
    assert_eq!(owner["idlePhysicalSessions"], 0);
    assert_eq!(owner["activeLogicalStreams"], 0);
    assert_eq!(owner["currentLogicalBufferBytes"], 0);
    assert_eq!(owner["ownerStateBytesLowerBound"], 0);
    assert_eq!(owner["ownerPaddingSchemeBytes"], 0);
    assert_eq!(owner["activeBuilds"], 0);
    assert_eq!(owner["shutdownTimedOut"], false);
}

async fn stop_anytls_owner_registry_promptly(
    stop: SharedResidentStopSignal,
    owner_thread: std::thread::JoinHandle<()>,
) {
    let started = Instant::now();
    stop_anytls_owner_registry(stop, owner_thread).await;
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "AnyTLS owner stop waited for network progress: {:?}",
        started.elapsed(),
    );
}

#[path = "anytls_owner_live/capacity.rs"]
mod capacity;
#[path = "anytls_owner_live/sessions.rs"]
mod sessions;
#[path = "anytls_owner_live/shutdown.rs"]
mod shutdown;
