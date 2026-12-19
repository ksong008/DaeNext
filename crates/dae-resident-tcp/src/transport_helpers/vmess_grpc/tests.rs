use super::*;
use dae_outbound::shared_transport::grpc_hunk_frame;

const TEST_UUID: &str = "11111111-1111-4111-8111-111111111111";
const TEST_TARGET: &str = "example.com:443";
const RESPONSE_PAYLOAD: &[u8] = b"response while the upload window is blocked";

#[tokio::test(flavor = "current_thread")]
async fn blocked_grpc_upload_window_does_not_block_vmess_download() {
    const INITIAL_WINDOW_BYTES: u32 = 8 * 1024;
    const UPLOAD_BYTES: usize = 256 * 1024;

    let session =
        dae_outbound::vmess::aead_tcp_client_session_start(TEST_UUID, TEST_TARGET, &[]).unwrap();
    let request = session.request.clone();
    let initial_request = session.first_write.clone();
    let (client_io, server_io) = tokio::io::duplex(64 * 1024);
    let (blocked_upload_seen, blocked_upload_observed) = tokio::sync::oneshot::channel();

    let server_task = tokio::spawn(async move {
        let mut connection = h2::server::Builder::new()
            .initial_window_size(INITIAL_WINDOW_BYTES)
            .handshake::<_, Bytes>(server_io)
            .await
            .unwrap();
        let (http_request, mut respond) = connection.accept().await.unwrap().unwrap();
        let mut body = http_request.into_body();
        tokio::spawn(async move {
            let first = body.data().await.unwrap().unwrap();
            body.flow_control().release_capacity(first.len()).unwrap();

            let blocked_chunk = body.data().await.unwrap().unwrap();
            assert!(!blocked_chunk.is_empty());
            let _ = blocked_upload_seen.send(());

            let response = http::Response::builder()
                .status(200)
                .version(http::Version::HTTP_2)
                .body(())
                .unwrap();
            let mut response_stream = respond.send_response(response, false).unwrap();
            let vmess_response =
                dae_outbound::vmess::aead_tcp_response_packet(&request, RESPONSE_PAYLOAD).unwrap();
            response_stream
                .send_data(
                    Bytes::from(grpc_hunk_frame(&vmess_response).unwrap()),
                    false,
                )
                .unwrap();

            std::future::pending::<()>().await;
        });
        while connection.accept().await.is_some() {}
    });

    let request = http::Request::builder()
        .method(http::Method::POST)
        .version(http::Version::HTTP_2)
        .uri("https://grpc.fixture.invalid/GunService/Tun")
        .body(())
        .unwrap();
    let (mut send_stream, mut response, connection_task) =
        open_grpc_h2_stream_on_io(client_io, request, &initial_request)
            .await
            .unwrap();
    let (mut inbound, application) = tokio::io::duplex(64 * 1024);
    let (mut application_read, mut application_write) = tokio::io::split(application);
    let stop = ResidentStopSignal::shared();
    let application_stop = Arc::clone(&stop);
    let metrics = ResidentDataplaneMetrics::default();

    let relay = relay_tcp_over_vmess_grpc_h2(
        &mut inbound,
        &mut send_stream,
        &mut response,
        stop,
        session,
        DirectTcpRelayStats::default(),
        &metrics,
    );
    let application = async move {
        let upload =
            tokio::spawn(
                async move { application_write.write_all(&vec![0x5a; UPLOAD_BYTES]).await },
            );
        time::timeout(Duration::from_secs(1), blocked_upload_observed)
            .await
            .expect("VMess gRPC fixture did not fill the upload window")
            .expect("VMess gRPC fixture dropped the upload observation");

        let mut response = vec![0_u8; RESPONSE_PAYLOAD.len()];
        time::timeout(
            Duration::from_secs(1),
            application_read.read_exact(&mut response),
        )
        .await
        .expect("VMess gRPC download stalled behind the blocked upload window")
        .unwrap();
        assert_eq!(response, RESPONSE_PAYLOAD);

        application_stop.store(true, Ordering::Release);
        upload.abort();
        let _ = upload.await;
    };

    let (relay, ()) = tokio::join!(relay, application);
    let stats = relay.unwrap();
    assert_eq!(stats.direct_to_client, RESPONSE_PAYLOAD.len());

    connection_task.abort();
    let _ = connection_task.await;
    server_task.abort();
    let _ = server_task.await;
}
