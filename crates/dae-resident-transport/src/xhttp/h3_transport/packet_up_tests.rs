use super::*;
use bytes::Buf;
use dae_outbound::shared_transport::test_support::{quic_server_config, self_signed_tls_identity};
use dae_resident_model::{ResidentEchPlan, ResidentUtlsFingerprintPlan};
use h3::server;
use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use tokio::sync::{mpsc, oneshot};

use super::super::xmux::xhttp_xmux_test_lease;

fn server_config() -> quinn::ServerConfig {
    let identity = self_signed_tls_identity(&["localhost"]).unwrap();
    quic_server_config(
        &identity,
        &[b"h3".to_vec()],
        Arc::new(quinn::TransportConfig::default()),
    )
    .unwrap()
}

fn packet_up_endpoint(server: SocketAddr) -> ResidentXhttpEndpointPlan {
    ResidentXhttpEndpointPlan {
        server_host: server.ip().to_string(),
        server_port: server.port(),
        server_name: "localhost".to_owned(),
        alpn: vec!["h3".to_owned()],
        stream_host: "localhost".to_owned(),
        stream_path: "/xhttp".to_owned(),
        mode: ResidentXhttpMode::PacketUp,
        settings: ResidentXhttpSettingsPlan::official_default(),
        xmux: None,
        allow_insecure: true,
        tls_fragment: None,
        utls_fingerprint: None,
        ech: None,
        reality: None,
    }
}

fn h3_snapshot(root_pem: &[u8]) -> Arc<dae_tls::SystemCaSnapshot> {
    let ca_path = std::env::temp_dir().join(format!(
        "dae-h3-hybrid-ca-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..),
    ));
    std::fs::write(&ca_path, root_pem).unwrap();
    let snapshot = dae_tls::SystemCaSnapshot::load_from_path(ca_path.clone());
    std::fs::remove_file(ca_path).unwrap();
    Arc::new(snapshot.unwrap())
}

fn hybrid_h3_fixture() -> (quinn::Endpoint, Arc<dae_tls::SystemCaSnapshot>) {
    use dae_outbound::shared_transport::test_support::{
        TestCertificateValidity, signed_tls_certificate_chain,
    };
    use rustls::pki_types::PrivatePkcs8KeyDer;

    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let snapshot = h3_snapshot(&chain.root_pem());
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
    let identity = chain.leaf_identity;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![identity.certificate_der().into()],
            PrivatePkcs8KeyDer::from(identity.private_key.serialize_der()).into(),
        )
        .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(crypto)),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    (server, snapshot)
}

#[tokio::test]
async fn verified_xhttp_h3_delivers_body_with_a_hybrid_only_peer() {
    check_craftls_hybrid_h3_response(false).await;
}

#[tokio::test]
async fn explicit_insecure_xhttp_h3_delivers_a_response_without_configured_roots() {
    check_craftls_hybrid_h3_response(true).await;
}

async fn check_craftls_hybrid_h3_response(allow_insecure: bool) {
    let (server, snapshot) = hybrid_h3_fixture();
    let address = server.local_addr().unwrap();
    let mut endpoint = packet_up_endpoint(address);
    endpoint.allow_insecure = allow_insecure;
    let provider =
        xhttp_h3_tls_provider(&endpoint, QuicEndpointIdentityRole::XhttpPrimary).unwrap();
    assert_eq!(provider, ResidentXhttpQuicTlsProvider::Rustls);
    let system_ca = (!allow_insecure).then_some(snapshot);
    let (config, anchors) =
        build_xhttp_h3_client_config_with_system_ca(&endpoint, provider, system_ca, None).unwrap();
    assert!(anchors.is_none());
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(config);
    let (release, released) = oneshot::channel();

    time::timeout(Duration::from_secs(5), async {
        let serve = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            let mut h3: server::Connection<_, Bytes> =
                server::Connection::new(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
            let (request, mut response) = h3
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(request.method(), http::Method::GET);
            response
                .send_response(http::Response::new(()))
                .await
                .unwrap();
            response
                .send_data(Bytes::from_static(b"hybrid h3"))
                .await
                .unwrap();
            response.finish().await.unwrap();
            released.await.unwrap();
        };
        let fetch = async {
            let connection = client.connect(address, "localhost").unwrap().await.unwrap();
            assert!(
                connection
                    .handshake_data()
                    .unwrap()
                    .is::<quinn::crypto::rustls::HandshakeData>()
            );
            let (mut driver, mut requests) = xhttp_h3_client_builder(provider)
                .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let driver =
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            let mut response = requests
                .send_request(xhttp_h3_request(http::Method::GET, &endpoint, "", false).unwrap())
                .await
                .unwrap();
            response.finish().await.unwrap();
            assert_eq!(
                response.recv_response().await.unwrap().status(),
                http::StatusCode::OK
            );
            let mut body = Vec::new();
            while let Some(mut chunk) = response.recv_data().await.unwrap() {
                let remaining = chunk.remaining();
                body.extend(chunk.copy_to_bytes(remaining));
            }
            assert_eq!(body, b"hybrid h3");
            release.send(()).unwrap();
            driver.abort();
            let _ = driver.await;
        };
        tokio::join!(serve, fetch);
    })
    .await
    .unwrap();
}

async fn delayed_h3_download_headers(stream_one: bool, ua: Option<&'static str>) {
    let server_endpoint = dae_outbound::shared_transport::test_support::quic_server_endpoint(
        server_config(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server_endpoint.local_addr().unwrap();
    let accepting = server_endpoint.clone();
    let (release, released) = oneshot::channel();
    let server = tokio::spawn(async move {
        let connection = accepting.accept().await.unwrap().await.unwrap();
        let mut incoming: server::Connection<h3_quinn::Connection, Bytes> =
            server::Connection::new(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
        let (request, mut download) = incoming
            .accept()
            .await
            .unwrap()
            .unwrap()
            .resolve_request()
            .await
            .unwrap();
        let mut received = Vec::new();
        let marker = match ua {
            None => "Chrome/",
            Some("firefox") => "Firefox/",
            Some(custom) => custom,
        };
        assert!(
            request.headers()["user-agent"]
                .to_str()
                .unwrap()
                .contains(marker)
        );
        assert_eq!(
            request
                .headers()
                .get("sec-fetch-mode")
                .map(|v| v.to_str().unwrap()),
            (ua != Some("Custom-UA/1")).then_some("cors")
        );
        if stream_one {
            assert_eq!(request.method(), http::Method::POST);
            while let Some(mut chunk) = download.recv_data().await.unwrap() {
                let remaining = chunk.remaining();
                received.extend_from_slice(&chunk.copy_to_bytes(remaining));
            }
            assert_eq!(received, b"prefixpayload");
        } else {
            assert_eq!(request.method(), http::Method::GET);
            let (request, mut upload) = incoming
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            assert_eq!(request.method(), http::Method::POST);
            while let Some(mut chunk) = upload.recv_data().await.unwrap() {
                let remaining = chunk.remaining();
                received.extend_from_slice(&chunk.copy_to_bytes(remaining));
            }
            assert_eq!(received, b"first packet");
            upload.send_response(http::Response::new(())).await.unwrap();
            upload.finish().await.unwrap();
        }
        download
            .send_response(http::Response::new(()))
            .await
            .unwrap();
        download
            .send_data(Bytes::from_static(b"reply"))
            .await
            .unwrap();
        download.finish().await.unwrap();
        let _ = released.await;
    });

    let mut endpoint = packet_up_endpoint(address);
    if let Some(ua) = ua {
        endpoint
            .settings
            .headers
            .insert("user-agent".into(), ua.into());
    }
    let mut client_endpoint = dae_outbound::shared_transport::test_support::quic_client_endpoint(
        "0.0.0.0:0".parse().unwrap(),
    )
    .unwrap();
    client_endpoint.set_default_client_config(
        build_xhttp_h3_client_config(&endpoint, ResidentXhttpQuicTlsProvider::Rustls, None)
            .unwrap(),
    );
    let connection = client_endpoint
        .connect(address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut client) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    let driver = tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    let mut download;
    let mut stream_upload = None;
    if stream_one {
        let request = xhttp_h3_request(http::Method::POST, &endpoint, "", true).unwrap();
        let mut stream = client.send_request(request).await.unwrap();
        stream
            .send_data(Bytes::from_static(b"prefix"))
            .await
            .unwrap();
        let (send, recv) = stream.split();
        download = XhttpDownloadClient::H3StreamOne {
            recv: xhttp_h3_response_body(recv, None, "xHTTP H3 stream-one"),
        };
        let mut upload = XhttpStreamUploadClient::H3StreamOne {
            send,
            connection: None,
            xmux_lease: None,
        };
        assert!(
            poll_xhttp_download_data(&mut download)
                .await
                .unwrap()
                .is_none()
        );
        send_xhttp_stream_data(&mut upload, Bytes::from_static(b"payload"), true)
            .await
            .unwrap();
        stream_upload = Some(upload);
    } else {
        let recv = time::timeout(
            Duration::from_secs(2),
            open_xhttp_h3_download_stream(&endpoint, client.clone(), "session", None),
        )
        .await
        .expect("download waited for response headers before allowing upload")
        .unwrap();
        download = XhttpDownloadClient::H3 {
            recv,
            connection: None,
            xmux_lease: None,
        };
        assert!(
            poll_xhttp_download_data(&mut download)
                .await
                .unwrap()
                .is_none()
        );
        time::timeout(Duration::from_secs(2), async {
            begin_xhttp_h3_packet_up_request(
                &mut client,
                &endpoint,
                "session",
                0,
                Bytes::from_static(b"first packet"),
                None,
            )
            .await
            .unwrap()
            .await
            .unwrap();
        })
        .await
        .expect("upload blocked behind download response headers");
    }
    assert_eq!(
        time::timeout(
            Duration::from_secs(2),
            read_xhttp_download_data(&mut download)
        )
        .await
        .unwrap()
        .unwrap(),
        Some(Bytes::from_static(b"reply"))
    );
    close_xhttp_download_client(download).await;
    if let Some(upload) = stream_upload {
        close_xhttp_stream_upload_client(upload).await;
    }
    release.send(()).unwrap();
    server.await.unwrap();
    drop(client);
    connection.close(0_u32.into(), b"deferred headers test complete");
    driver.abort();
    let _ = driver.await;
    client_endpoint.wait_idle().await;
    server_endpoint.close(0_u32.into(), b"deferred headers test complete");
    server_endpoint.wait_idle().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn download_headers_waiting_for_upload_do_not_block_h3_packet_up() {
    for ua in [None, Some("firefox"), Some("Custom-UA/1")] {
        delayed_h3_download_headers(false, ua).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stream_one_headers_are_read_after_further_h3_upload() {
    delayed_h3_download_headers(true, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h3_keep_alive_parameter_reaches_both_tls_providers() {
    for (provider, period) in [
        (ResidentXhttpQuicTlsProvider::Rustls, 1),
        (ResidentXhttpQuicTlsProvider::RustlsChrome, 1),
        (ResidentXhttpQuicTlsProvider::Rustls, 0),
        (ResidentXhttpQuicTlsProvider::RustlsChrome, 0),
    ] {
        let server_endpoint = dae_outbound::shared_transport::test_support::quic_server_endpoint(
            server_config(),
            "127.0.0.1:0".parse().unwrap(),
        )
        .unwrap();
        let address = server_endpoint.local_addr().unwrap();
        let accepting = server_endpoint.clone();
        let (release, released) = oneshot::channel();
        let server = tokio::spawn(async move {
            let connection = accepting.accept().await.unwrap().await.unwrap();
            let _ = released.await;
            drop(connection);
        });
        let mut endpoint = packet_up_endpoint(address);
        let mut xmux = ResidentXhttpXmuxPlan::official_default();
        xmux.h_keep_alive_period = period;
        endpoint.xmux = Some(xmux);
        let mut client_endpoint =
            dae_outbound::shared_transport::test_support::quic_client_endpoint(
                "0.0.0.0:0".parse().unwrap(),
            )
            .unwrap();
        client_endpoint.set_default_client_config(
            build_xhttp_h3_client_config(&endpoint, provider, None).unwrap(),
        );
        let connection = client_endpoint
            .connect(address, "localhost")
            .unwrap()
            .await
            .unwrap();
        // Let handshake ACKs settle before observing the idle keepalive.
        time::sleep(Duration::from_millis(100)).await;
        let initial_pings = connection.stats().frame_tx.ping;
        let timeout = if period == 0 { 12_500 } else { 2_500 };
        time::timeout(Duration::from_millis(timeout), async {
            while connection.stats().frame_tx.ping == initial_pings {
                assert!(
                    connection.close_reason().is_none(),
                    "H3 closed before its keepalive"
                );
                time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("configured/default H3 keepalive was not sent");
        release.send(()).unwrap();
        server.await.unwrap();
        connection.close(0_u32.into(), b"keepalive test complete");
        client_endpoint.wait_idle().await;
        server_endpoint.close(0_u32.into(), b"keepalive test complete");
        server_endpoint.wait_idle().await;
    }
}

#[test]
fn h3_ech_fails_closed_for_every_quic_tls_provider() {
    const ECH_CONFIG_LIST: &str =
        "AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA==";

    let mut endpoint = packet_up_endpoint("127.0.0.1:443".parse().unwrap());
    endpoint.ech = Some(ResidentEchPlan::new(
        dae_outbound::shared_transport::EchConfigList::parse_base64(ECH_CONFIG_LIST).unwrap(),
    ));

    for provider in [
        ResidentXhttpQuicTlsProvider::Rustls,
        ResidentXhttpQuicTlsProvider::RustlsChrome,
        ResidentXhttpQuicTlsProvider::RustlsChromeHybrid,
    ] {
        let error = match build_xhttp_h3_client_config(&endpoint, provider, None) {
            Ok(_) => panic!("{} silently accepted ECH", provider.as_str()),
            Err(error) => error,
        };
        assert!(error.contains("xHTTP H3 ECH is unavailable"));
        assert!(error.contains(provider.as_str()));
        assert!(error.contains("authenticated retry configs"));
    }
}

#[test]
fn h3_download_provider_and_session_namespace_follow_the_endpoint_plan() {
    let mut endpoint = packet_up_endpoint("127.0.0.1:443".parse().unwrap());
    endpoint.utls_fingerprint = Some(ResidentUtlsFingerprintPlan {
        source: "downloadSettings.tlsSettings.fingerprint",
        requested: "chrome".to_owned(),
        name: "chrome".to_owned(),
        canonical: "chrome_auto".to_owned(),
        family: dae_outbound::shared_transport::UTLS_FAMILY_CHROME.to_owned(),
        client: "Chrome".to_owned(),
        randomized: false,
        alpn_policy: dae_outbound::shared_transport::UTLS_ALPN_POLICY_AUTO.to_owned(),
        default_alpn: vec!["h2".to_owned(), "http/1.1".to_owned()],
    });
    let provider =
        xhttp_h3_tls_provider(&endpoint, QuicEndpointIdentityRole::XhttpDownload).unwrap();
    assert_eq!(provider, ResidentXhttpQuicTlsProvider::RustlsChrome);

    let primary = xhttp_h3_session_namespace(
        &endpoint,
        QuicEndpointIdentityRole::XhttpPrimary,
        provider,
        None,
    );
    let download = xhttp_h3_session_namespace(
        &endpoint,
        QuicEndpointIdentityRole::XhttpDownload,
        provider,
        None,
    );
    assert_ne!(primary, download);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_h3_responses_do_not_serialize_packet_up_requests() {
    let server_endpoint = dae_outbound::shared_transport::test_support::quic_server_endpoint(
        server_config(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let accepting_endpoint = server_endpoint.clone();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let (release_tx, mut release_rx) = mpsc::channel::<(u64, http::StatusCode)>(3);
    let server_task = tokio::spawn(async move {
        let connection = accepting_endpoint.accept().await.unwrap().await.unwrap();
        let h3_connection = h3_quinn::Connection::new(connection);
        let mut incoming: server::Connection<h3_quinn::Connection, Bytes> =
            server::Connection::new(h3_connection).await.unwrap();
        let mut accepted = Vec::new();
        let mut responses = BTreeMap::new();
        for _ in 0..3 {
            let request = incoming.accept().await.unwrap().unwrap();
            let (request, mut stream) = request.resolve_request().await.unwrap();
            let seq = request
                .uri()
                .path()
                .rsplit('/')
                .next()
                .unwrap()
                .parse::<u64>()
                .unwrap();
            let mut payload = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                while chunk.has_remaining() {
                    let read = chunk.chunk().len();
                    payload.extend_from_slice(chunk.chunk());
                    chunk.advance(read);
                }
            }
            accepted.push((seq, Bytes::from(payload)));
            responses.insert(seq, stream);
        }
        accepted_tx.send(accepted).unwrap();
        while let Some((seq, status)) = release_rx.recv().await {
            let mut stream = responses.remove(&seq).unwrap();
            let response = http::Response::builder().status(status).body(()).unwrap();
            stream.send_response(response).await.unwrap();
            stream.finish().await.unwrap();
        }
    });

    let endpoint = packet_up_endpoint(server_address);
    let mut client_endpoint = dae_outbound::shared_transport::test_support::quic_client_endpoint(
        "0.0.0.0:0".parse().unwrap(),
    )
    .unwrap();
    client_endpoint.set_default_client_config(
        build_xhttp_h3_client_config(&endpoint, ResidentXhttpQuicTlsProvider::Rustls, None)
            .unwrap(),
    );
    let connection = client_endpoint
        .connect(server_address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let h3_connection = h3_quinn::Connection::new(connection.clone());
    let (mut driver, mut client) = h3::client::new(h3_connection).await.unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|context| driver.poll_close(context)).await;
    });

    let mut completions = Vec::new();
    for (seq, payload) in [
        (1, Bytes::from_static(b"first")),
        (2, Bytes::from_static(b"second")),
        (3, Bytes::from_static(b"third")),
    ] {
        let completion = time::timeout(
            Duration::from_secs(1),
            begin_xhttp_h3_packet_up_request(&mut client, &endpoint, "session", seq, payload, None),
        )
        .await
        .expect("packet-up begin waited for response")
        .unwrap();
        completions.push(completion);
    }

    let accepted = time::timeout(Duration::from_secs(1), accepted_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        accepted,
        vec![
            (1, Bytes::from_static(b"first")),
            (2, Bytes::from_static(b"second")),
            (3, Bytes::from_static(b"third")),
        ]
    );

    release_tx.send((3, http::StatusCode::OK)).await.unwrap();
    time::timeout(Duration::from_secs(1), completions.pop().unwrap())
        .await
        .unwrap()
        .unwrap();
    release_tx
        .send((2, http::StatusCode::SERVICE_UNAVAILABLE))
        .await
        .unwrap();
    let rejected = time::timeout(Duration::from_secs(1), completions.pop().unwrap())
        .await
        .unwrap()
        .unwrap_err();
    assert!(rejected.contains("503"));
    release_tx.send((1, http::StatusCode::OK)).await.unwrap();
    time::timeout(Duration::from_secs(1), completions.pop().unwrap())
        .await
        .unwrap()
        .unwrap();

    drop(release_tx);
    drop(client);
    server_task.await.unwrap();
    connection.close(0_u32.into(), b"xhttp h3 packet-up test complete");
    driver_task.abort();
    client_endpoint.wait_idle().await;
    server_endpoint.close(0_u32.into(), b"xhttp h3 packet-up test complete");
    server_endpoint.wait_idle().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn low_request_budget_h3_rotation_keeps_the_replacement_lease() {
    let server_endpoint = dae_outbound::shared_transport::test_support::quic_server_endpoint(
        server_config(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let server_address = server_endpoint.local_addr().unwrap();
    let accepting_endpoint = server_endpoint.clone();
    let (accepted_tx, accepted_rx) = oneshot::channel();
    let server_task = tokio::spawn(async move {
        let connection = accepting_endpoint.accept().await.unwrap().await.unwrap();
        let h3_connection = h3_quinn::Connection::new(connection);
        let mut incoming: server::Connection<h3_quinn::Connection, Bytes> =
            server::Connection::new(h3_connection).await.unwrap();
        accepted_tx.send(()).unwrap();
        let _ = incoming.accept().await;
    });

    let endpoint = packet_up_endpoint(server_address);
    let mut client_endpoint = dae_outbound::shared_transport::test_support::quic_client_endpoint(
        "0.0.0.0:0".parse().unwrap(),
    )
    .unwrap();
    client_endpoint.set_default_client_config(
        build_xhttp_h3_client_config(&endpoint, ResidentXhttpQuicTlsProvider::Rustls, None)
            .unwrap(),
    );
    let connection = client_endpoint
        .connect(server_address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let h3_connection = h3_quinn::Connection::new(connection.clone());
    let (mut driver, client) = h3::client::new(h3_connection).await.unwrap();
    let driver_task = tokio::spawn(async move {
        let _ = std::future::poll_fn(|context| driver.poll_close(context)).await;
    });
    accepted_rx.await.unwrap();

    let (old_lease, old_usage) = xhttp_xmux_test_lease(1);
    let old_request = old_lease.request_handle();
    assert!(
        !old_request.use_for_packet_up_post(),
        "the first POST must exhaust a one-request physical budget"
    );

    let (new_lease, new_usage) = xhttp_xmux_test_lease(2);
    let replacement = XhttpH3EndpointClient {
        client: client.clone(),
        connection: None,
        xmux_lease: Some(new_lease),
    };
    let mut active_client = client;
    let mut active_connection = None;
    let mut active_lease = Some(old_lease);
    let mut active_request = Some(old_request);
    assert!(
        install_xhttp_h3_packet_up_replacement(
            &mut active_client,
            &mut active_connection,
            &mut active_lease,
            &mut active_request,
            replacement,
        )
        .is_none()
    );

    assert_eq!(old_usage.open_usage.load(Ordering::Acquire), 0);
    assert_eq!(new_usage.open_usage.load(Ordering::Acquire), 1);
    let active_request = active_request.as_ref().unwrap();
    assert!(active_request.use_for_packet_up_post());
    assert!(
        !active_request.use_for_packet_up_post(),
        "each H3 POST must consume exactly one request-budget unit"
    );
    assert_eq!(new_usage.left_requests.load(Ordering::Acquire), 0);

    drop(active_lease.take());
    assert_eq!(new_usage.open_usage.load(Ordering::Acquire), 0);
    drop(active_client);
    connection.close(0_u32.into(), b"xhttp h3 packet-up rotation test complete");
    server_task.await.unwrap();
    driver_task.abort();
    client_endpoint.wait_idle().await;
    server_endpoint.close(0_u32.into(), b"xhttp h3 packet-up rotation test complete");
    server_endpoint.wait_idle().await;
}

#[tokio::test]
async fn verified_craftls_h3_sends_settings_and_static_qpack_and_reads_a_response() {
    use tokio::io::AsyncReadExt;

    fn varint(input: &mut &[u8]) -> u64 {
        let width = 1 << (input[0] >> 6);
        let (prefix, tail) = input.split_at(width);
        *input = tail;
        prefix[1..]
            .iter()
            .fold(u64::from(prefix[0] & 63), |value, byte| {
                (value << 8) | u64::from(*byte)
            })
    }

    let (server, snapshot) = hybrid_h3_fixture();
    let address = server.local_addr().unwrap();
    let mut endpoint = packet_up_endpoint(address);
    endpoint.allow_insecure = false;
    let provider =
        xhttp_h3_tls_provider(&endpoint, QuicEndpointIdentityRole::XhttpPrimary).unwrap();
    assert_eq!(provider, ResidentXhttpQuicTlsProvider::Rustls);
    let (config, _) =
        build_xhttp_h3_client_config_with_system_ca(&endpoint, provider, Some(snapshot), None)
            .unwrap();
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(config);
    let (release, released) = oneshot::channel();
    time::timeout(Duration::from_secs(5), async {
        let peer = async {
            let connection = server.accept().await.unwrap().await.unwrap();
            // Supply the peer control stream and inspect the actual client streams.
            let mut control = connection.open_uni().await.unwrap();
            control.write_all(&[0, 4, 0]).await.unwrap();
            loop {
                let mut stream = connection.accept_uni().await.unwrap();
                if stream.read_u8().await.unwrap() != 0 {
                    continue;
                }
                assert_eq!(stream.read_u8().await.unwrap(), 4);
                let length = stream.read_u8().await.unwrap();
                assert!(length < 64);
                let mut frame = vec![0; usize::from(length)];
                stream.read_exact(&mut frame).await.unwrap();
                let mut payload = frame.as_slice();
                let mut settings = BTreeMap::new();
                while !payload.is_empty() {
                    let key = varint(&mut payload);
                    assert!(settings.insert(key, varint(&mut payload)).is_none());
                }
                assert_eq!(settings.get(&6), Some(&((1 << 62) - 1)));
                assert_eq!(settings.get(&0x33), Some(&0));
                assert_eq!(settings.get(&1).copied().unwrap_or(0), 0);
                assert_eq!(settings.get(&7).copied().unwrap_or(0), 0);
                break;
            }
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            let request = receive.read_to_end(4096).await.unwrap();
            let mut frame = request.as_slice();
            assert_eq!(varint(&mut frame), 1);
            let header_length = varint(&mut frame) as usize;
            let (headers, tail) = frame.split_at(header_length);
            // Zero required insert count and base, then static GET and HTTPS.
            assert_eq!(&headers[..4], &[0, 0, 0xd1, 0xd7]);
            frame = tail;
            while !frame.is_empty() {
                let kind = varint(&mut frame);
                assert!(kind >= 0x21 && (kind - 0x21).is_multiple_of(0x1f));
                let length = varint(&mut frame) as usize;
                frame = &frame[length..];
            }
            // A static :status 200 HEADERS block followed by DATA and stream FIN.
            send.write_all(&[1, 3, 0, 0, 0xd9, 0, 3, b'o', b'k', b'!'])
                .await
                .unwrap();
            send.finish().unwrap();
            released.await.unwrap();
            connection.close(0_u32.into(), b"control stream verification complete");
        };
        let fetch = async {
            let connection = client.connect(address, "localhost").unwrap().await.unwrap();
            assert!(
                connection
                    .handshake_data()
                    .unwrap()
                    .is::<quinn::crypto::rustls::HandshakeData>()
            );
            let (mut driver, mut requests) = xhttp_h3_client_builder(provider)
                .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
                .await
                .unwrap();
            let driver =
                tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
            let mut request = requests
                .send_request(
                    http::Request::get("https://localhost/control-proof")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
            request.finish().await.unwrap();
            assert_eq!(
                request.recv_response().await.unwrap().status(),
                http::StatusCode::OK
            );
            assert_eq!(request.recv_data().await.unwrap().unwrap().chunk(), b"ok!");
            assert!(request.recv_data().await.unwrap().is_none());
            release.send(()).unwrap();
            driver.abort();
            let _ = driver.await;
        };
        tokio::join!(peer, fetch);
    })
    .await
    .unwrap();
    client.wait_idle().await;
    server.close(0_u32.into(), b"test complete");
    server.wait_idle().await;
}

#[tokio::test]
async fn craftls_h3_resumes_only_with_the_same_cache_and_trust_snapshot() {
    use dae_outbound::shared_transport::test_support::{
        TestCertificateValidity, signed_tls_certificate_chain, tls13_server_config,
    };
    use rustls::pki_types::PrivatePkcs8KeyDer;
    use rustls::sign::{CertifiedKey, SingleCertAndKey};
    use std::sync::atomic::AtomicUsize;

    let chain =
        signed_tls_certificate_chain("localhost", TestCertificateValidity::Current).unwrap();
    let pem = chain.root_pem();
    let snapshot = h3_snapshot(&pem);
    let refreshed = h3_snapshot(&pem);
    let signatures = Arc::new(AtomicUsize::new(0));
    let make_server_config = || {
        let identity = &chain.leaf_identity;
        let mut tls = (*tls13_server_config(identity, &[b"h3".to_vec()]).unwrap()).clone();
        let key = PrivatePkcs8KeyDer::from(identity.private_key.serialize_der()).into();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        let certificate = CertifiedKey::new(
            vec![identity.certificate.der().clone()],
            Arc::new(CountingSigningKey {
                key,
                signatures: signatures.clone(),
            }),
        );
        tls.cert_resolver = Arc::new(SingleCertAndKey::from(certificate));
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        quinn::ServerConfig::with_crypto(Arc::new(crypto))
    };
    let server = dae_outbound::shared_transport::test_support::quic_server_endpoint(
        make_server_config(),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let mut endpoint = packet_up_endpoint(address);
    endpoint.allow_insecure = false;
    let provider =
        xhttp_h3_tls_provider(&endpoint, QuicEndpointIdentityRole::XhttpPrimary).unwrap();
    assert_eq!(provider, ResidentXhttpQuicTlsProvider::Rustls);
    let cache = dae_outbound_quic::runtime_tls::new_session_cache();
    // Each attempt uses a new local QUIC endpoint and performs an H3 exchange.
    for (snapshot, cached, clear, restart, resumed) in [
        (&snapshot, true, false, false, false),
        (&snapshot, true, false, false, true),
        (&refreshed, true, false, false, false),
        (&refreshed, true, false, false, true),
        (&refreshed, true, true, false, false),
        (&refreshed, true, false, true, false),
        (&refreshed, true, false, false, true),
        (&refreshed, false, false, false, false),
    ] {
        if clear {
            assert_eq!(cache.clear(), 1);
        }
        if restart {
            server.set_server_config(Some(make_server_config()));
        }
        let sessions = cached.then(|| cache.clone());
        let (config, _) = build_xhttp_h3_client_config_with_system_ca(
            &endpoint,
            provider,
            Some(Arc::clone(snapshot)),
            sessions,
        )
        .unwrap();
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let (release, released) = oneshot::channel();
        let before = signatures.load(Ordering::Relaxed);
        time::timeout(Duration::from_secs(5), async {
            let peer = async {
                let connection = server.accept().await.unwrap().await.unwrap();
                // TLS 1.3 authenticates with a certificate signature on every
                // full handshake. An accepted PSK skips CertificateVerify.
                assert_eq!(
                    signatures.load(Ordering::Relaxed) - before,
                    usize::from(!resumed)
                );
                let mut h3: server::Connection<_, Bytes> =
                    server::Connection::new(h3_quinn::Connection::new(connection.clone()))
                        .await
                        .unwrap();
                let (request, mut stream) = h3
                    .accept()
                    .await
                    .unwrap()
                    .unwrap()
                    .resolve_request()
                    .await
                    .unwrap();
                assert_eq!(request.uri().path(), "/resumption-proof");
                stream.send_response(http::Response::new(())).await.unwrap();
                stream
                    .send_data(Bytes::from_static(b"complete"))
                    .await
                    .unwrap();
                stream.finish().await.unwrap();
                released.await.unwrap();
                connection.close(0_u32.into(), b"response received");
            };
            let fetch = async {
                let connection = client
                    .connect_with(config, address, "localhost")
                    .unwrap()
                    .await
                    .unwrap();
                let (mut driver, mut requests) = xhttp_h3_client_builder(provider)
                    .build::<_, _, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                let driver =
                    tokio::spawn(
                        async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await },
                    );
                let mut request = requests
                    .send_request(
                        http::Request::get("https://localhost/resumption-proof")
                            .body(())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                request.finish().await.unwrap();
                assert_eq!(request.recv_response().await.unwrap().status(), 200);
                assert_eq!(
                    request.recv_data().await.unwrap().unwrap().chunk(),
                    b"complete"
                );
                assert!(request.recv_data().await.unwrap().is_none());
                release.send(()).unwrap();
                driver.abort();
                let _ = driver.await;
            };
            tokio::join!(peer, fetch);
        })
        .await
        .unwrap();
        client.wait_idle().await;
    }
    server.close(0_u32.into(), b"test complete");
    server.wait_idle().await;
}

#[derive(Debug)]
struct CountingSigningKey {
    key: Arc<dyn rustls::sign::SigningKey>,
    signatures: Arc<std::sync::atomic::AtomicUsize>,
}

impl rustls::sign::SigningKey for CountingSigningKey {
    fn choose_scheme(
        &self,
        offered: &[rustls::SignatureScheme],
    ) -> Option<Box<dyn rustls::sign::Signer>> {
        self.key.choose_scheme(offered).map(|signer| {
            Box::new(CountingSigner {
                signer,
                signatures: self.signatures.clone(),
            }) as Box<_>
        })
    }

    fn algorithm(&self) -> rustls::SignatureAlgorithm {
        self.key.algorithm()
    }
}

#[derive(Debug)]
struct CountingSigner {
    signer: Box<dyn rustls::sign::Signer>,
    signatures: Arc<std::sync::atomic::AtomicUsize>,
}

impl rustls::sign::Signer for CountingSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        self.signatures.fetch_add(1, Ordering::Relaxed);
        self.signer.sign(message)
    }

    fn scheme(&self) -> rustls::SignatureScheme {
        self.signer.scheme()
    }
}
