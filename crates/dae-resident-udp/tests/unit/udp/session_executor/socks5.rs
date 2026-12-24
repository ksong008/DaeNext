use super::*;

use crate::plan::ResidentXhttpSettingsPlan;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

const TEST_SECOND_ACCEPT_TIMEOUT: Duration = Duration::from_millis(100);

fn socks5_proxy(server: SocketAddr) -> ResidentProxyPlan {
    ResidentProxyPlan {
        node_dns: None,
        graph_id: "test-graph".to_owned(),
        graph_link_hash: "test-hash".to_owned(),
        redacted_link_source: "test-source".to_owned(),
        protocol: "socks5",
        group_name: "test-group".to_owned(),
        group_policy: "fixed".to_owned(),
        node_tag: "test-node".to_owned(),
        server_host: server.ip().to_string(),
        server_port: server.port(),
        server_name: server.ip().to_string(),
        alpn: Vec::new(),
        flow: String::new(),
        net: "tcp".to_owned(),
        stream_host: String::new(),
        stream_path: String::new(),
        grpc_mode: GrpcMode::Gun,
        xhttp_download: None,
        xhttp_mode: ResidentXhttpMode::PacketUp,
        xhttp_settings: ResidentXhttpSettingsPlan::official_default(),
        xhttp_xmux: None,
        vless_mux: None,
        vless_hysteria: None,
        tls: "none".to_owned(),
        allow_insecure: false,
        tcp_tls_trust: None,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
        handler: ResidentProxyProtocolPlan::Socks5Tcp {
            username: String::new(),
            password: String::new(),
        },
        execution: None,
        chain_parent: None,
        mark: 0,
        mptcp: false,
    }
}

async fn serve_udp_associate_once(listener: tokio::net::TcpListener, relay: SocketAddr) -> bool {
    let _control = accept_association(&listener, relay).await;
    time::timeout(TEST_SECOND_ACCEPT_TIMEOUT, listener.accept())
        .await
        .is_ok()
}

async fn accept_association(
    listener: &tokio::net::TcpListener,
    relay: SocketAddr,
) -> tokio::net::TcpStream {
    let (mut control, _) = listener.accept().await.unwrap();
    let mut greeting_head = [0_u8; 2];
    control.read_exact(&mut greeting_head).await.unwrap();
    assert_eq!(greeting_head[0], 5);
    let mut methods = vec![0_u8; greeting_head[1] as usize];
    control.read_exact(&mut methods).await.unwrap();
    control.write_all(&[5, 0]).await.unwrap();

    let mut request = [0_u8; 10];
    control.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..4], &[5, 3, 0, 1]);

    let SocketAddr::V4(relay) = relay else {
        panic!("test relay must be IPv4");
    };
    let mut response = vec![5, 0, 0, 1];
    response.extend_from_slice(&relay.ip().octets());
    response.extend_from_slice(&relay.port().to_be_bytes());
    control.write_all(&response).await.unwrap();
    control
}

#[tokio::test(flavor = "current_thread")]
async fn udp_associate_reuses_existing_control_and_relay() {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let server = listener.local_addr().unwrap();
    let relay = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let server_task = tokio::spawn(serve_udp_associate_once(listener, relay_addr));
    let mut proxy = socks5_proxy(server);
    proxy.materialize_execution();
    let binding = ResidentProxyBinding::configuration(Arc::new(proxy)).unwrap();
    let mut session = Socks5UdpAssociateSession::default();
    // The actor starts batching before the first UDP ASSOCIATE handshake.
    // Replacing the unopened relay must retain its batch and profile limit.
    session.relay.batch = Some(Vec::with_capacity(16));
    session.relay.batch_limit = 16;
    let target: SocketAddr = "192.0.2.1:5300".parse().unwrap();
    session.exchange(&binding, target, b"first").await.unwrap();
    assert_eq!(session.relay.batch_limit, 16);
    assert_eq!(session.relay.batch.as_ref().unwrap().len(), 1);
    let mut executor = UdpSessionExecutor::Socks5(Box::new(session));
    let results = executor.flush_datagram_batch(0).await;
    assert_eq!(results.len(), 1);
    assert!(results[0].is_ok());
    let mut received = [0; 64];
    let len = time::timeout(Duration::from_secs(1), relay.recv(&mut received))
        .await
        .unwrap()
        .unwrap();
    let decoded = udp_packet::unwrap(&received[..len]).unwrap();
    assert_eq!(decoded.target.socket_addr(), Some(target));
    assert_eq!(decoded.payload, b"first");
    let UdpSessionExecutor::Socks5(mut session) = executor else {
        unreachable!()
    };
    session.ensure_open(&binding).await.unwrap();
    let first_peer = session.control.as_ref().unwrap().peer_addr().unwrap();
    session.ensure_open(&binding).await.unwrap();
    let second_peer = session.control.as_ref().unwrap().peer_addr().unwrap();

    assert_eq!(first_peer, second_peer);
    assert!(session.relay.is_open());
    assert!(
        !server_task.await.unwrap(),
        "unexpected second control connection"
    );
}

#[test]
fn udp_associate_response_source_is_checked_before_payload_access() {
    let session = Socks5UdpAssociateSession::default();
    let expected: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let other: SocketAddr = "192.0.2.2:53".parse().unwrap();
    let packet = udp_packet::wrap_target(&other.to_string(), b"response").unwrap();
    let mut response = session.decode_response(&packet).unwrap();
    let expectation = response.fixed_target_expectation(expected);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::UnexpectedWireSource)
    );
}

#[test]
fn udp_associate_domain_response_is_rejected_for_a_fixed_socket_target() {
    let session = Socks5UdpAssociateSession::default();
    let expected: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let packet = udp_packet::wrap_target("example.invalid:53", b"response").unwrap();
    let mut response = session.decode_response(&packet).unwrap();
    let expectation = response.fixed_target_expectation(expected);
    assert_eq!(
        response.take_fixed_target_payload(expectation).validation(),
        UdpFixedTargetValidation::Dropped(UdpResponseDropReason::MalformedIdentity)
    );
}

impl Socks5UdpAssociateSession {
    pub(super) fn decode_response(&self, response: &[u8]) -> Result<UdpExchangeResult, String> {
        decode_socks5_response(response)
    }
}

async fn closed_association() -> (
    Socks5UdpAssociateSession,
    ResidentProxyBinding,
    tokio::net::TcpListener,
    tokio::net::UdpSocket,
) {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let relay = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let mut proxy = socks5_proxy(listener.local_addr().unwrap());
    proxy.materialize_execution();
    let binding = ResidentProxyBinding::configuration(Arc::new(proxy)).unwrap();
    let mut session = Socks5UdpAssociateSession::default();
    let (opened, server) = tokio::join!(
        session.ensure_open(&binding),
        accept_association(&listener, relay.local_addr().unwrap())
    );
    opened.unwrap();
    drop(server);
    let control = session.control.as_ref().unwrap();
    time::timeout(Duration::from_secs(1), async {
        // Wait for EOF without consuming readiness on behalf of the executor.
        assert_eq!(control.peek(&mut [0]).await.unwrap(), 0);
    })
    .await
    .unwrap();
    (session, binding, listener, relay)
}

#[tokio::test]
async fn eof_reopens_on_next_packet_without_spinning_or_replaying() {
    let (mut session, binding, listener, old) = closed_association().await;
    let wait = time::timeout(Duration::from_secs(1), session.wait_response())
        .await
        .unwrap()
        .unwrap();
    assert!(wait.is_none());
    assert!(session.control.is_none());
    assert!(!session.relay.is_open());
    assert!(
        time::timeout(Duration::from_millis(10), session.wait_response())
            .await
            .is_err()
    );
    let relay = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = "192.0.2.1:5300".parse().unwrap();
    let (sent, _control) = time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            session.exchange(&binding, target, b"next"),
            accept_association(&listener, relay.local_addr().unwrap())
        )
    })
    .await
    .unwrap();
    sent.unwrap();
    let mut data = [0; 64];
    let len = time::timeout(Duration::from_secs(1), relay.recv(&mut data))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(udp_packet::unwrap(&data[..len]).unwrap().payload, b"next");
    assert!(
        time::timeout(Duration::from_millis(10), old.recv(&mut data))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dns_and_batch_check_control_even_when_send_wins_the_race() {
    let (mut session, _, _, _) = closed_association().await;
    let target = "192.0.2.1:53".parse().unwrap();
    assert!(session.begin_dns_send(target, b"dns").unwrap().is_none());
    assert!(session.control.is_none());
    let (mut session, binding, listener, _old) = closed_association().await;
    session.relay.batch = Some(Vec::with_capacity(4));
    session.relay.batch_limit = 4;
    let relay = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let (sent, _control) = time::timeout(Duration::from_secs(1), async {
        tokio::join!(
            session.exchange(&binding, target, b"first"),
            accept_association(&listener, relay.local_addr().unwrap())
        )
    })
    .await
    .unwrap();
    sent.unwrap();
    assert_eq!(session.relay.batch_limit, 4);
    assert_eq!(session.relay.batch.as_ref().unwrap().len(), 1);
    assert_eq!(
        session.relay.remote_candidates,
        [relay.local_addr().unwrap()]
    );
}
