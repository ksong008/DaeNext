use super::*;

const TEST_UUID: &str = "11111111-1111-4111-8111-111111111111";
const TEST_TARGET: &str = "example.com:443";
const DELAYED_REQUEST: &[u8] = b"delayed application request";
const DELAYED_RESPONSE: &[u8] = b"delayed application response";

#[tokio::test]
async fn raw_relay_uploads_delayed_first_payload_before_response_header() {
    let session = aead_tcp_client_session_start(TEST_UUID, TEST_TARGET, &[]).unwrap();
    let request = session.request.clone();
    let request_header_len = session.first_write.len();
    let (mut inbound, mut application) = tokio::io::duplex(64 * 1024);
    let (mut proxy, mut server) = tokio::io::duplex(64 * 1024);
    proxy.write_all(&session.first_write).await.unwrap();
    let stop = ResidentStopSignal::shared();
    let metrics = ResidentDataplaneMetrics::default();

    let relay = relay_tcp_over_vmess_aead_async(
        &mut inbound,
        &mut proxy,
        stop,
        session,
        DirectTcpRelayStats::default(),
        &metrics,
        Vec::new(),
    );
    let server = async move {
        let mut header = vec![0_u8; request_header_len];
        server.read_exact(&mut header).await.unwrap();
        let mut delayed_upload = [0_u8; 1];
        time::timeout(
            Duration::from_secs(1),
            server.read_exact(&mut delayed_upload),
        )
        .await
        .expect("VMess relay must upload application data before a response header")
        .unwrap();
        let response =
            dae_outbound::vmess::aead_tcp_response_packet(&request, DELAYED_RESPONSE).unwrap();
        server.write_all(&response).await.unwrap();
        server.shutdown().await.unwrap();
    };
    let application = async move {
        time::sleep(Duration::from_millis(20)).await;
        application.write_all(DELAYED_REQUEST).await.unwrap();
        application.shutdown().await.unwrap();
        let mut response = vec![0_u8; DELAYED_RESPONSE.len()];
        application.read_exact(&mut response).await.unwrap();
        assert_eq!(response, DELAYED_RESPONSE);
    };

    let (relay, (), ()) = tokio::join!(relay, server, application);
    let stats = relay.unwrap();
    assert_eq!(stats.client_to_direct, DELAYED_REQUEST.len());
    assert_eq!(stats.direct_to_client, DELAYED_RESPONSE.len());
}

#[tokio::test]
async fn websocket_relay_uploads_delayed_first_payload_before_response_header() {
    let session = aead_tcp_client_session_start(TEST_UUID, TEST_TARGET, &[]).unwrap();
    let request = session.request.clone();
    let first_frame =
        dae_outbound::shared_transport::websocket_client_binary_frame_with_random_mask(
            &session.first_write,
        )
        .unwrap();
    let first_frame_len = first_frame.len();
    let (mut inbound, mut application) = tokio::io::duplex(64 * 1024);
    let (mut proxy, mut server) = tokio::io::duplex(64 * 1024);
    proxy.write_all(&first_frame).await.unwrap();
    let stop = ResidentStopSignal::shared();
    let metrics = ResidentDataplaneMetrics::default();

    let relay = relay_tcp_over_vmess_websocket_aead_async(
        &mut inbound,
        &mut proxy,
        stop,
        session,
        DirectTcpRelayStats::default(),
        &metrics,
        Vec::new(),
    );
    let server = async move {
        let mut header_frame = vec![0_u8; first_frame_len];
        server.read_exact(&mut header_frame).await.unwrap();
        let mut delayed_upload_frame = [0_u8; 1];
        time::timeout(
            Duration::from_secs(1),
            server.read_exact(&mut delayed_upload_frame),
        )
        .await
        .expect("VMess WebSocket relay must upload before a response header")
        .unwrap();
        let response =
            dae_outbound::vmess::aead_tcp_response_packet(&request, DELAYED_RESPONSE).unwrap();
        let response_frame =
            dae_outbound::shared_transport::websocket_server_binary_frame(&response).unwrap();
        server.write_all(&response_frame).await.unwrap();
        server.shutdown().await.unwrap();
    };
    let application = async move {
        time::sleep(Duration::from_millis(20)).await;
        application.write_all(DELAYED_REQUEST).await.unwrap();
        application.shutdown().await.unwrap();
        let mut response = vec![0_u8; DELAYED_RESPONSE.len()];
        application.read_exact(&mut response).await.unwrap();
        assert_eq!(response, DELAYED_RESPONSE);
    };

    let (relay, (), ()) = tokio::join!(relay, server, application);
    let stats = relay.unwrap();
    assert_eq!(stats.client_to_direct, DELAYED_REQUEST.len());
    assert_eq!(stats.direct_to_client, DELAYED_RESPONSE.len());
}

#[tokio::test]
async fn websocket_relay_answers_ping_while_waiting_for_response_payload() {
    let session = aead_tcp_client_session_start(TEST_UUID, TEST_TARGET, &[]).unwrap();
    let request = session.request.clone();
    let first_frame =
        dae_outbound::shared_transport::websocket_client_binary_frame_with_random_mask(
            &session.first_write,
        )
        .unwrap();
    let first_frame_len = first_frame.len();
    let (mut inbound, mut application) = tokio::io::duplex(64 * 1024);
    let (mut proxy, mut server) = tokio::io::duplex(64 * 1024);
    proxy.write_all(&first_frame).await.unwrap();
    let stop = ResidentStopSignal::shared();
    let metrics = ResidentDataplaneMetrics::default();

    let relay = relay_tcp_over_vmess_websocket_aead_async(
        &mut inbound,
        &mut proxy,
        stop,
        session,
        DirectTcpRelayStats::default(),
        &metrics,
        Vec::new(),
    );
    let server = async move {
        let mut header_frame = vec![0_u8; first_frame_len];
        server.read_exact(&mut header_frame).await.unwrap();

        let ping_payload = b"keepalive";
        let mut ping = vec![0x89, ping_payload.len() as u8];
        ping.extend_from_slice(ping_payload);
        server.write_all(&ping).await.unwrap();

        let mut pong = vec![0_u8; 2 + 4 + ping_payload.len()];
        time::timeout(Duration::from_secs(1), server.read_exact(&mut pong))
            .await
            .expect("VMess WebSocket relay must answer a server ping")
            .unwrap();
        assert_eq!(pong[0] & 0x0f, 0x0a);
        assert_ne!(pong[1] & 0x80, 0);

        let response =
            dae_outbound::vmess::aead_tcp_response_packet(&request, DELAYED_RESPONSE).unwrap();
        let response_frame =
            dae_outbound::shared_transport::websocket_server_binary_frame(&response).unwrap();
        server.write_all(&response_frame).await.unwrap();
        server.shutdown().await.unwrap();
    };
    let application = async move {
        let mut response = vec![0_u8; DELAYED_RESPONSE.len()];
        application.read_exact(&mut response).await.unwrap();
        assert_eq!(response, DELAYED_RESPONSE);
    };

    let (relay, (), ()) = tokio::join!(relay, server, application);
    let stats = relay.unwrap();
    assert_eq!(stats.client_to_direct, 0);
    assert_eq!(stats.direct_to_client, DELAYED_RESPONSE.len());
}

#[tokio::test]
async fn raw_relay_stop_cancels_wait_before_response_header() {
    let session = aead_tcp_client_session_start(TEST_UUID, TEST_TARGET, &[]).unwrap();
    let (mut inbound, _application) = tokio::io::duplex(64 * 1024);
    let (mut proxy, _server) = tokio::io::duplex(64 * 1024);
    proxy.write_all(&session.first_write).await.unwrap();
    let stop = ResidentStopSignal::shared();
    let relay_stop = Arc::clone(&stop);
    let metrics = ResidentDataplaneMetrics::default();

    let relay = relay_tcp_over_vmess_aead_async(
        &mut inbound,
        &mut proxy,
        stop,
        session,
        DirectTcpRelayStats::default(),
        &metrics,
        Vec::new(),
    );
    let cancel = async move {
        time::sleep(Duration::from_millis(20)).await;
        relay_stop.store(true, Ordering::Relaxed);
    };

    let (relay, ()) = tokio::join!(relay, cancel);
    let stats = relay.unwrap();
    assert_eq!(stats.client_to_direct, 0);
    assert_eq!(stats.direct_to_client, 0);
}
