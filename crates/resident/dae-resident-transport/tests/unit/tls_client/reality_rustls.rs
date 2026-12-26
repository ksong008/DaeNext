use super::*;
use aws_lc_rs::agreement::{self, PrivateKey, UnparsedPublicKey};
use dae_outbound_stream::shared_transport::resolve_utls_client_hello_id;

#[test]
fn product_reality_authenticates_actual_classical_and_hybrid_client_hellos() {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            for profile in [
                None,
                Some("chrome"),
                Some("chrome_132"),
                Some("chrome_152"),
                Some("chrome_155"),
                Some("firefox_105"),
                Some("safari_16_0"),
                Some("firefox"),
                Some("safari"),
            ] {
                for use_endpoint in [false, true] {
                    let private = PrivateKey::generate(&agreement::X25519).unwrap();
                    let public = private.compute_public_key().unwrap();
                    let mut proxy = test_fixtures::test_tls_proxy(
                        &resolve_utls_client_hello_id(profile.unwrap_or("chrome")).unwrap(),
                    );
                    if profile.is_none() {
                        proxy.utls_fingerprint = None;
                    }
                    proxy.tls = "reality".into();
                    proxy.reality = Some(ResidentRealityUnderlayPlan {
                        public_key: public.as_ref().try_into().unwrap(),
                        short_id: vec![1, 2, 3, 4],
                        spider_x: "/".into(),
                        mldsa65_verify: None,
                    });
                    proxy.materialize_execution();
                    let policy = ResidentTlsFactorySelection::from_proxy(&proxy)
                        .unwrap()
                        .policy;
                    assert!(supports(&proxy, &policy));
                    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let address = listener.local_addr().unwrap();
                    let capture = async {
                        let (mut tcp, _) = listener.accept().await.unwrap();
                        let mut header = [0; 5];
                        tcp.read_exact(&mut header).await.unwrap();
                        assert_eq!(header[0], 22);
                        let mut hello =
                            vec![0; usize::from(u16::from_be_bytes([header[3], header[4]]))];
                        tcp.read_exact(&mut hello).await.unwrap();
                        hello
                    };
                    let connect = async {
                        let result = if use_endpoint {
                            let endpoint = ResidentXhttpEndpointPlan {
                                node_dns: None,
                                server_host: "127.0.0.1".into(),
                                server_port: address.port(),
                                server_name: proxy.server_name.clone(),
                                alpn: vec!["h2".into()],
                                stream_host: proxy.stream_host.clone(),
                                stream_path: proxy.stream_path.clone(),
                                mode: proxy.xhttp_mode,
                                settings: proxy.xhttp_settings.clone(),
                                xmux: None,
                                allow_insecure: false,
                                tls_fragment: None,
                                utls_fingerprint: proxy.utls_fingerprint.clone(),
                                ech: None,
                                reality: proxy.reality.clone(),
                            };
                            let policy =
                                ResidentTlsFactorySelection::from_xhttp_endpoint(&endpoint)
                                    .unwrap()
                                    .policy;
                            assert!(supports_xhttp_endpoint(&endpoint, &policy));
                            open_async_xhttp_endpoint_tls_client(&endpoint, 0, false).await
                        } else {
                            open_async_vless_tls_client_with_flow_at_candidates(
                                &proxy,
                                &[address],
                                0,
                                false,
                            )
                            .await
                        };
                        let error = result.err().expect("capture peer terminates the handshake");
                        assert!(error.starts_with("Craftls REALITY handshake"), "{error}");
                    };
                    let (mut hello, ()) = time::timeout(std::time::Duration::from_secs(5), async {
                        tokio::join!(capture, connect)
                    })
                    .await
                    .unwrap();
                    assert_eq!(hello[38], 32);
                    let session = hello[39..71].to_vec();
                    let shares = shares(&hello);
                    let expected = if matches!(profile, Some("firefox_105" | "safari_16_0")) {
                        29
                    } else {
                        0x11ec
                    };
                    assert!(shares.iter().any(|(group, _)| *group == expected));
                    let component = shares.iter().find(|(group, _)| *group == 29).unwrap().1;
                    let secret = agreement::agree(
                        &private,
                        UnparsedPublicKey::new(&agreement::X25519, component),
                        (),
                        |secret| Ok(secret.to_vec()),
                    )
                    .unwrap();
                    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &hello[6..26]);
                    let prk = salt.extract(&secret);
                    let mut key = [0; 32];
                    prk.expand(&[b"REALITY"], &aead::AES_256_GCM)
                        .unwrap()
                        .fill(&mut key)
                        .unwrap();
                    let cipher = aead::LessSafeKey::new(
                        aead::UnboundKey::new(&aead::AES_256_GCM, &key).unwrap(),
                    );
                    let nonce: [u8; 12] = hello[26..38].try_into().unwrap();
                    hello[39..71].fill(0);
                    let mut ciphertext = session.clone();
                    let token = cipher
                        .open_in_place(
                            aead::Nonce::assume_unique_for_key(nonce),
                            aead::Aad::from(&hello),
                            &mut ciphertext,
                        )
                        .unwrap();
                    assert_eq!(
                        &token[..3],
                        &dae_outbound_stream::shared_transport::reality::reality_client_version()
                    );
                    assert_eq!(&token[8..12], &[1, 2, 3, 4]);
                    assert_eq!(&token[12..], &[0; 4]);
                    let timestamp = u32::from_be_bytes(token[4..8].try_into().unwrap());
                    assert!(UnixTime::now().as_secs().abs_diff(u64::from(timestamp)) <= 2);
                    let mut altered = session.clone();
                    altered[0] ^= 1;
                    assert!(
                        cipher
                            .open_in_place(
                                aead::Nonce::assume_unique_for_key(nonce),
                                aead::Aad::from(&hello),
                                &mut altered
                            )
                            .is_err()
                    );
                    hello[6] ^= 1;
                    let mut ciphertext = session;
                    assert!(
                        cipher
                            .open_in_place(
                                aead::Nonce::assume_unique_for_key(nonce),
                                aead::Aad::from(&hello),
                                &mut ciphertext
                            )
                            .is_err()
                    );
                }
            }
        });
}

fn shares(hello: &[u8]) -> Vec<(u16, &[u8])> {
    let mut offset = 39 + usize::from(hello[38]);
    let length = usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2 + length;
    offset += 1 + usize::from(hello[offset]);
    let length = usize::from(u16::from_be_bytes([hello[offset], hello[offset + 1]]));
    offset += 2;
    let end = offset + length;
    while offset < end {
        let kind = u16::from_be_bytes([hello[offset], hello[offset + 1]]);
        let length = usize::from(u16::from_be_bytes([hello[offset + 2], hello[offset + 3]]));
        offset += 4;
        if kind == 51 {
            let mut entries = &hello[offset + 2..offset + length];
            let mut result = Vec::new();
            while !entries.is_empty() {
                let kind = u16::from_be_bytes([entries[0], entries[1]]);
                let length = usize::from(u16::from_be_bytes([entries[2], entries[3]]));
                result.push((kind, &entries[4..4 + length]));
                entries = &entries[4 + length..];
            }
            return result;
        }
        offset += length;
    }
    panic!("ClientHello has no key share");
}

fn authentication() -> Authentication {
    Authentication {
        public_key: [1; 32],
        short_id: vec![1, 2, 3, 4],
        pqv: None,
        algorithms: rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        state: Mutex::new(None),
    }
}

#[test]
fn reality_rejects_reused_or_poisoned_authentication_state() {
    let authentication = authentication();
    let exchange = rustls::crypto::aws_lc_rs::kx_group::REALITY_X25519
        .start()
        .unwrap();
    let mut hello = vec![0; 71];
    hello[38] = 32;
    assert!(
        authentication
            .authenticate(exchange.as_ref(), &hello)
            .is_ok()
    );
    assert!(
        authentication
            .authenticate(exchange.as_ref(), &hello)
            .is_err()
    );
    assert!(authentication.server_hello(b"server").is_ok());
    assert!(authentication.server_hello(b"other").is_err());
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = authentication.state.lock().unwrap();
        panic!("injected authentication state poison");
    }));
    assert!(authentication.server_hello(b"server").is_err());
}

#[test]
fn reality_certificate_framing_and_authentication_reject_truncation_and_wrong_identity() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut encoded = vec![tag];
        if body.len() < 128 {
            encoded.push(body.len() as u8);
        } else {
            encoded.extend_from_slice(&[0x81, u8::try_from(body.len()).unwrap()]);
        }
        encoded.extend_from_slice(body);
        encoded
    }
    let algorithm = tlv(0x30, &[0x06, 0x03, 0x2b, 0x65, 0x70]);
    let public = [vec![0], vec![2; 32]].concat();
    let spki = tlv(0x30, &[algorithm.clone(), tlv(0x03, &public)].concat());
    // Minimal structural fixture. Real certificate and CertificateVerify
    // interoperability is checked by the authenticated Xray handshake matrix.
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[1]),
            algorithm.clone(),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            tlv(0x30, &[]),
            spki,
        ]
        .concat(),
    );
    let mut certificate = tlv(0x30, &[tbs, algorithm, tlv(0x03, &[0; 65])].concat());
    let public = super::certificate(&certificate).unwrap().public_key;
    let key = hmac::Key::new(hmac::HMAC_SHA512, &[7; 32]);
    let signature = hmac::sign(&key, public);
    let end = certificate.len();
    certificate[end - 64..].copy_from_slice(signature.as_ref());
    let authentication = authentication();
    *authentication.state.lock().unwrap() = Some(Transcript {
        key,
        client_hello: vec![1],
        server_hello: Some(vec![2]),
    });
    let verify = |der: &[u8]| {
        authentication.verify_server_cert(
            &CertificateDer::from(der),
            &[],
            &ServerName::try_from("reality.test").unwrap(),
            &[],
            UnixTime::now(),
        )
    };
    assert!(verify(&certificate).is_ok());
    for length in 0..certificate.len() {
        assert!(verify(&certificate[..length]).is_err());
    }
    certificate[end - 1] ^= 1;
    assert!(verify(&certificate).is_err());
    certificate[end - 1] ^= 1;
    certificate.push(0);
    assert!(verify(&certificate).is_err());
    for input in [
        &[0x30, 0x80][..],
        &[0x30, 0x81, 1, 0][..],
        &[0x30, 0x89, 0xff][..],
    ] {
        assert!(super::certificate(input).is_err());
    }
}
