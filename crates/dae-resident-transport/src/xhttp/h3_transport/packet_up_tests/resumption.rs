use super::*;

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
