use super::*;

use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use bytes::Bytes;
use dae_outbound::shared_transport::test_support::{
    boring_quic_server_config, self_signed_tls_identity,
};
use h3::server;
use http::{Response, StatusCode};
use tokio::sync::{Barrier, Notify, oneshot};

use crate::plan::build_resident_proxy_plan_for_node;
use crate::quic_endpoint_metrics_snapshot;
use dae_resident_plan::ResidentProxyBinding;
use dae_resident_transport::QuicEndpointCallerClass;
use dae_runtime_control::AbsoluteDeadline;

const SERVER_NAME: &str = "localhost";
const AUTH_HEADER: &str = "Hysteria-Auth";
const UDP_ENABLED_HEADER: &str = "Hysteria-UDP";
const BANDWIDTH_HEADER: &str = "Hysteria-CC-RX";
const AUTH_PATH: &str = "/auth";

#[derive(Clone, Copy)]
enum Hysteria2OwnerAuthBehavior {
    UdpEnabled,
    TcpOnly,
    Reject,
    WaitForRelease,
}

struct Hysteria2OwnerTestServer {
    address: SocketAddr,
    auth_count: Arc<AtomicUsize>,
    connection_count: Arc<AtomicUsize>,
    current_connection: Arc<Mutex<Option<quinn::Connection>>>,
    auth_release: Arc<Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Hysteria2OwnerTestServer {
    async fn start() -> Self {
        Self::start_with_auth(Hysteria2OwnerAuthBehavior::UdpEnabled).await
    }

    async fn start_on(ip: std::net::IpAddr) -> Self {
        Self::start_with_auth_on(Hysteria2OwnerAuthBehavior::UdpEnabled, ip).await
    }

    async fn start_with_auth(auth_behavior: Hysteria2OwnerAuthBehavior) -> Self {
        Self::start_with_auth_on(
            auth_behavior,
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        )
        .await
    }

    async fn start_with_auth_on(
        auth_behavior: Hysteria2OwnerAuthBehavior,
        ip: std::net::IpAddr,
    ) -> Self {
        let identity = self_signed_tls_identity(&[SERVER_NAME]).unwrap();
        let server_config = boring_quic_server_config(
            &identity,
            &[b"h3".to_vec()],
            Arc::new(quinn::TransportConfig::default()),
        )
        .unwrap();
        let endpoint = dae_outbound::shared_transport::test_support::boring_quic_server_endpoint(
            server_config,
            SocketAddr::new(ip, 0),
        )
        .unwrap();
        let address = endpoint.local_addr().unwrap();
        let auth_count = Arc::new(AtomicUsize::new(0));
        let connection_count = Arc::new(AtomicUsize::new(0));
        let current_connection = Arc::new(Mutex::new(None));
        let auth_release = Arc::new(Notify::new());
        let task_auth_count = Arc::clone(&auth_count);
        let task_connection_count = Arc::clone(&connection_count);
        let task_current_connection = Arc::clone(&current_connection);
        let task_auth_release = Arc::clone(&auth_release);
        let task = tokio::spawn(async move {
            while let Some(connecting) = endpoint.accept().await {
                let task_auth_count = Arc::clone(&task_auth_count);
                let task_connection_count = Arc::clone(&task_connection_count);
                let task_current_connection = Arc::clone(&task_current_connection);
                let task_auth_release = Arc::clone(&task_auth_release);
                tokio::spawn(async move {
                    let Ok(connection) = connecting.await else {
                        return;
                    };
                    task_connection_count.fetch_add(1, Ordering::Relaxed);
                    *task_current_connection
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                        Some(connection.clone());
                    serve_hysteria2_owner_connection(
                        connection,
                        task_auth_count,
                        auth_behavior,
                        task_auth_release,
                    )
                    .await;
                });
            }
        });
        Self {
            address,
            auth_count,
            connection_count,
            current_connection,
            auth_release,
            task,
        }
    }

    fn close_current(&self) {
        if let Some(connection) = self
            .current_connection
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
        {
            connection.close(0_u32.into(), b"owner rebuild test");
        }
    }

    fn release_auth(&self) {
        self.auth_release.notify_one();
    }
}

impl Drop for Hysteria2OwnerTestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn serve_hysteria2_owner_connection(
    connection: quinn::Connection,
    auth_count: Arc<AtomicUsize>,
    auth_behavior: Hysteria2OwnerAuthBehavior,
    auth_release: Arc<Notify>,
) {
    let h3_connection = h3_quinn::Connection::new(connection.clone());
    let Ok(mut incoming): Result<server::Connection<h3_quinn::Connection, Bytes>, _> =
        server::Connection::new(h3_connection).await
    else {
        return;
    };
    let Some(Some(request)) = incoming.accept().await.ok() else {
        return;
    };
    let Ok((request, mut stream)) = request.resolve_request().await else {
        return;
    };
    assert_eq!(request.uri().path(), AUTH_PATH);
    assert!(request.headers().contains_key(AUTH_HEADER));
    while stream.recv_data().await.unwrap().is_some() {}
    auth_count.fetch_add(1, Ordering::Relaxed);
    if matches!(auth_behavior, Hysteria2OwnerAuthBehavior::WaitForRelease) {
        auth_release.notified().await;
    }
    let status = match auth_behavior {
        Hysteria2OwnerAuthBehavior::Reject => StatusCode::UNAUTHORIZED,
        Hysteria2OwnerAuthBehavior::UdpEnabled
        | Hysteria2OwnerAuthBehavior::TcpOnly
        | Hysteria2OwnerAuthBehavior::WaitForRelease => StatusCode::from_u16(233).unwrap(),
    };
    let udp_enabled = !matches!(
        auth_behavior,
        Hysteria2OwnerAuthBehavior::TcpOnly | Hysteria2OwnerAuthBehavior::Reject
    );
    let response = Response::builder()
        .status(status)
        .header(
            UDP_ENABLED_HEADER,
            if udp_enabled { "true" } else { "false" },
        )
        .header(BANDWIDTH_HEADER, "0")
        .body(())
        .unwrap();
    if stream.send_response(response).await.is_err() {
        return;
    }
    if stream.finish().await.is_err() {
        return;
    }

    let stream_connection = connection.clone();
    let stream_task = tokio::spawn(async move {
        loop {
            let Ok((mut send, mut recv)) = stream_connection.accept_bi().await else {
                return;
            };
            tokio::spawn(async move {
                let frame_type = read_test_varint(&mut recv).await;
                assert_eq!(
                    frame_type,
                    dae_outbound::hysteria2::HYSTERIA2_FRAME_TYPE_TCP_REQUEST
                );
                let target_len = read_test_varint(&mut recv).await as usize;
                let mut target = vec![0_u8; target_len];
                recv.read_exact(&mut target).await.unwrap();
                assert!(!target.is_empty());
                let padding_len = read_test_varint(&mut recv).await as usize;
                let mut padding = vec![0_u8; padding_len];
                recv.read_exact(&mut padding).await.unwrap();
                send.write_all(&[0, 0, 0]).await.unwrap();
                send.finish().unwrap();
                let _ = send.stopped().await;
            });
        }
    });
    let datagram_connection = connection.clone();
    let datagram_task = tokio::spawn(async move {
        loop {
            let Ok(encoded) = datagram_connection.read_datagram().await else {
                return;
            };
            let request = dae_outbound::hysteria2::decode_hysteria2_udp_message(&encoded).unwrap();
            let response = dae_outbound::hysteria2::Hysteria2UdpMessage::new(
                request.session_id(),
                request.target(),
                request.payload(),
            )
            .unwrap();
            datagram_connection
                .send_datagram(Bytes::from(
                    dae_outbound::hysteria2::encode_hysteria2_udp_message(&response).unwrap(),
                ))
                .unwrap();
        }
    });

    let _ = connection.closed().await;
    stream_task.abort();
    datagram_task.abort();
    drop(incoming);
}

async fn read_test_varint(recv: &mut quinn::RecvStream) -> u64 {
    let mut first = [0_u8; 1];
    recv.read_exact(&mut first).await.unwrap();
    let length = 1_usize << (first[0] >> 6);
    let mut value = u64::from(first[0] & 0x3f);
    if length > 1 {
        let mut rest = vec![0_u8; length - 1];
        recv.read_exact(&mut rest).await.unwrap();
        for byte in rest {
            value = (value << 8) | u64::from(byte);
        }
    }
    value
}

fn owner_test_proxy(address: SocketAddr, generation: u64) -> ResidentProxyBinding {
    owner_test_proxy_for_authority(&address.to_string(), generation, "owner-test-auth")
}

fn owner_test_proxy_for_authority(
    authority: &str,
    generation: u64,
    auth: &str,
) -> ResidentProxyBinding {
    let sections = dae_config::parser::parse_config(
        r#"
        global {
        allow_insecure: false
        }
        routing {
        fallback: direct
        }
        "#,
    )
    .unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let link = format!("hysteria2://{auth}@{authority}?insecure=1&sni={SERVER_NAME}#owner-test",);
    let mut proxy = build_resident_proxy_plan_for_node(
        &config,
        "owner-test".to_owned(),
        "owner-test-node".to_owned(),
        link,
    )
    .unwrap();
    proxy.materialize_execution();
    ResidentProxyBinding::resident(
        Arc::new(proxy),
        dae_runtime_control::OwnerGeneration::new(generation),
    )
    .expect("materialized Hysteria2 owner test binding")
}

fn owner_deadline() -> AbsoluteDeadline {
    AbsoluteDeadline::from_now(Instant::now(), Duration::from_secs(3))
}

async fn exchange_tcp(connection: &quinn::Connection, target: &str) {
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    dae_outbound::hysteria2::write_hysteria2_tcp_request(&mut send, target)
        .await
        .unwrap();
    let response = dae_outbound::hysteria2::read_hysteria2_tcp_response(&mut recv)
        .await
        .unwrap();
    assert!(response.ok);
}

async fn exchange_udp(session: &mut Hysteria2UdpSessionLease, target: &str, payload: &[u8]) {
    let message =
        dae_outbound::hysteria2::Hysteria2UdpMessage::new(session.session_id(), target, payload)
            .unwrap();
    session
        .connection()
        .send_datagram(Bytes::from(
            dae_outbound::hysteria2::encode_hysteria2_udp_message(&message).unwrap(),
        ))
        .unwrap();
    let response = session
        .receive_until(Some(Instant::now() + Duration::from_secs(2)))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.session_id(), session.session_id());
    assert_eq!(response.target(), target);
    assert_eq!(response.payload(), payload);
}

async fn wait_until(mut predicate: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("owner integration state reached before timeout");
}

async fn stop_owner_registry(
    stop: SharedResidentStopSignal,
    owner_thread: JoinHandle<()>,
) -> Duration {
    let started = Instant::now();
    stop.store(true, Ordering::Release);
    tokio::task::spawn_blocking(move || owner_thread.join().unwrap())
        .await
        .unwrap();
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "Hysteria2 stop: {:?}",
        started.elapsed()
    );
    started.elapsed()
}

#[path = "hysteria2_owner_live_tests/authentication.rs"]
mod authentication;
#[path = "hysteria2_owner_live_tests/lifecycle.rs"]
mod lifecycle;
