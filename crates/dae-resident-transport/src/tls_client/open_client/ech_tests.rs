use std::sync::Arc;

use base64::{Engine, engine::general_purpose::STANDARD};
use boring::hpke::HpkeKey;
use boring::ssl::{SslAcceptor, SslConnector, SslEchKeys, SslMethod, SslVersion};
use boring::x509::X509;
use dae_outbound::shared_transport::test_support::{TestTlsIdentity, self_signed_tls_identity};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::*;
use crate::tls_client::config::configure_boring_certificate_verification;

const INNER_NAME: &str = "foobar.com";
const ECH_CONFIG_LIST: &str =
    "AD7+DQA6AAAgACC7Lynj4wV+BBnVL8X0QRh3b422HOpP33YHm5NgbFpiSAAIAAEAAQABAAMAB2VjaC5jb20AAA==";
const ECH_CONFIG: &str =
    "/g0AOgAAIAAguy8p4+MFfgQZ1S/F9EEYd2+NthzqT992B5uTYGxaYkgACAABAAEAAQADAAdlY2guY29tAAA=";
const ECH_KEY: &str = "nx3rjPVWNbMfaatuM+8AnorXKBktqxI3lEvHfD+pH4I=";
const ECH_CONFIG_2: &str =
    "/g0AOgEAIAAgfvtf7qKidLP//mlRnvrh+kmMYSz60A+MIocOvLAtdiUACAABAAEAAQADAAdlY2guY29tAAA=";
const ECH_KEY_2: &str = "pzVEJGz+sFNMYn7KLhGPVjzALmqi5686fbRyEx6ItoU=";

fn test_identity() -> TestTlsIdentity {
    self_signed_tls_identity(&[INNER_NAME, "ech.com"]).unwrap()
}

fn ech_acceptor(identity: &TestTlsIdentity, config_base64: &str, key_base64: &str) -> SslAcceptor {
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    acceptor.set_certificate(&identity.certificate).unwrap();
    acceptor.set_private_key(&identity.private_key).unwrap();
    acceptor.check_private_key().unwrap();

    let hpke_key = HpkeKey::dhkem_p256_sha256(&STANDARD.decode(key_base64).unwrap()).unwrap();
    let mut ech_keys = SslEchKeys::builder().unwrap();
    ech_keys
        .add_key(true, &STANDARD.decode(config_base64).unwrap(), hpke_key)
        .unwrap();
    acceptor.set_ech_keys(&ech_keys.build()).unwrap();
    acceptor.build()
}

fn ech_connector(certificate: &X509) -> SslConnector {
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    connector
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    connector.cert_store_mut().add_cert(certificate).unwrap();
    configure_boring_certificate_verification(&mut connector, false);
    connector.build()
}

async fn spawn_ech_server(
    acceptor: SslAcceptor,
    connection_count: usize,
) -> (std::net::SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = Arc::new(acceptor);
    let task = tokio::spawn(async move {
        for _ in 0..connection_count {
            let (tcp, _) = listener.accept().await.unwrap();
            let _ = tokio_boring::accept(&acceptor, tcp).await;
        }
    });
    (address, task)
}

async fn client_attempt(
    address: std::net::SocketAddr,
    connector: &SslConnector,
    config_list: &[u8],
) -> Result<(), ResidentEchHandshakeError> {
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut config = connector.configure().unwrap();
    config.set_ech_config_list(config_list).unwrap();
    let tcp = AsyncResidentTcpStream::new(tcp, None);
    match tokio_boring::connect(config, INNER_NAME, tcp).await {
        Ok(tls) if tls.ssl().ech_accepted() => Ok(()),
        Ok(_) => Err(ResidentEchHandshakeError::Failed(
            "test handshake completed without required ECH".to_owned(),
        )),
        Err(error) => Err(classify_boring_ech_handshake_error(
            ResidentBoringTlsConnectError::Handshake(error),
            false,
            "test",
        )),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boring_ech_loopback_accepts_official_config() {
    let identity = test_identity();
    let connector = ech_connector(&identity.certificate);
    let (address, server) = spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG, ECH_KEY), 1).await;
    let config_list = STANDARD.decode(ECH_CONFIG_LIST).unwrap();

    client_attempt(address, &connector, &config_list)
        .await
        .unwrap();
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chrome_132_accepts_real_ech_configuration() {
    verify_chrome_profile_accepts_ech("chrome_132").await;
}

#[tokio::test(flavor = "current_thread")]
async fn chrome_152_accepts_real_ech_configuration() {
    verify_chrome_profile_accepts_ech("chrome_152").await;
}

async fn verify_chrome_profile_accepts_ech(name: &str) {
    let identity = test_identity();
    let fingerprint = dae_outbound::shared_transport::resolve_utls_client_hello_id(name).unwrap();
    let mut proxy =
        crate::tls_client::utls_template_boring::capture_tests::test_tls_proxy(&fingerprint);
    proxy.server_name = INNER_NAME.to_owned();
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder
        .cert_store_mut()
        .add_cert(identity.certificate.clone())
        .unwrap();
    configure_boring_certificate_verification(&mut builder, false);
    let fp = proxy.utls_fingerprint.as_ref().unwrap();
    configure_boring_fingerprint(&mut builder, fp).unwrap();
    configure_utls_template_boring_context(&mut builder, fp, None).unwrap();
    builder.set_alpn_protos(b"\x02h2\x08http/1.1").unwrap();
    let entry = ResidentBoringTlsContextEntry::build(builder, "chrome ECH test").unwrap();
    let (address, server) = spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG, ECH_KEY), 1).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut config = entry.configure().unwrap();
    configure_utls_template_boring_ssl(&mut config, &proxy).unwrap();
    let config_list = STANDARD.decode(ECH_CONFIG_LIST).unwrap();
    config.set_ech_config_list(&config_list).unwrap();
    let tls = entry
        .connect(
            config,
            ResidentBoringTlsSessionKey::with_ech_config_list(INNER_NAME, &config_list),
            INNER_NAME,
            tcp,
        )
        .await
        .unwrap_or_else(|error| panic!("ECH handshake: {error}"));
    assert!(tls.ssl().ech_accepted());
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boring_ech_loopback_uses_one_authenticated_retry() {
    let identity = test_identity();
    let connector = ech_connector(&identity.certificate);
    let (address, server) =
        spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG_2, ECH_KEY_2), 2).await;
    let stale = STANDARD.decode(ECH_CONFIG_LIST).unwrap();

    let retry = match client_attempt(address, &connector, &stale).await {
        Err(ResidentEchHandshakeError::Rejected(retry)) => validated_ech_retry_config(retry)
            .expect("authenticated retry config must remain a valid ECHConfigList"),
        result => panic!("expected authenticated ECH rejection, got {result:?}"),
    };
    assert_ne!(retry.bytes(), stale);
    finish_boring_ech_retry_result(
        client_attempt(address, &connector, retry.bytes()).await,
        "test",
    )
    .unwrap();
    server.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn boring_ech_loopback_rejects_a_second_retry() {
    let identity = test_identity();
    let connector = ech_connector(&identity.certificate);
    let (first_address, first_server) =
        spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG_2, ECH_KEY_2), 1).await;
    let stale = STANDARD.decode(ECH_CONFIG_LIST).unwrap();
    let retry = match client_attempt(first_address, &connector, &stale).await {
        Err(ResidentEchHandshakeError::Rejected(retry)) => validated_ech_retry_config(retry)
            .expect("first authenticated retry config must be valid"),
        result => panic!("expected first ECH rejection, got {result:?}"),
    };
    first_server.await.unwrap();

    let (second_address, second_server) =
        spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG, ECH_KEY), 1).await;
    let error = finish_boring_ech_retry_result(
        client_attempt(second_address, &connector, retry.bytes()).await,
        "test",
    )
    .unwrap_err();
    assert_eq!(error, "test ECH rejected after one authenticated retry");
    second_server.await.unwrap();
}

#[cfg(feature = "experiment-rustls-tcp")]
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};

#[cfg(feature = "experiment-rustls-tcp")]
async fn craftls_ech_attempt(
    address: std::net::SocketAddr,
    roots: &rustls::RootCertStore,
    config_list: &[u8],
    profile: Option<rustls::client::ClientHelloProfile>,
) -> Result<(), ResidentEchHandshakeError> {
    let policy = ResidentTlsPolicy {
        server_name: INNER_NAME.into(),
        alpn: Vec::new(),
        verification: ResidentPeerVerificationPolicy::SystemRoots,
        session: ResidentTlsSessionPolicy::ProviderManagedNoEarlyData,
    };
    let tcp = TcpStream::connect(address).await.unwrap();
    let client = rustls_tcp::connect_ech(
        &policy,
        Some(roots),
        AsyncResidentTcpStream::new(tcp, None),
        config_list,
        profile,
        None,
    )
    .await?;
    assert!(matches!(client.engine, AsyncVlessTlsEngine::Rustls { .. }));
    Ok(())
}

#[cfg(feature = "experiment-rustls-tcp")]
#[tokio::test]
async fn craftls_ech_loopback_uses_authenticated_retry_and_limits_it_to_one() {
    let public = signed_tls_certificate_chain("ech.com", TestCertificateValidity::Current).unwrap();
    let inner = signed_tls_certificate_chain(INNER_NAME, TestCertificateValidity::Current).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for chain in [&public, &inner] {
        roots
            .add(chain.root_certificate.to_der().unwrap().into())
            .unwrap();
    }
    let (address, server) = spawn_ech_server(
        ech_acceptor(&public.leaf_identity, ECH_CONFIG_2, ECH_KEY_2),
        1,
    )
    .await;
    let stale = STANDARD.decode(ECH_CONFIG_LIST).unwrap();
    let retry = match craftls_ech_attempt(address, &roots, &stale, None).await {
        Err(ResidentEchHandshakeError::Rejected(retry)) => validated_ech_retry_config(retry)
            .expect("authenticated retry must encode a valid ECHConfigList"),
        result => panic!("expected authenticated ECH rejection, got {result:?}"),
    };

    let expected_config = STANDARD.decode(ECH_CONFIG_2).unwrap();
    let mut expected_list = u16::try_from(expected_config.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    expected_list.extend_from_slice(&expected_config);
    assert_eq!(retry.bytes(), expected_list);
    server.await.unwrap();
    let (address, server) = spawn_ech_server(
        ech_acceptor(&inner.leaf_identity, ECH_CONFIG_2, ECH_KEY_2),
        1,
    )
    .await;
    finish_boring_ech_retry_result(
        craftls_ech_attempt(address, &roots, retry.bytes(), None).await,
        "test",
    )
    .unwrap();
    server.await.unwrap();

    let (address, server) =
        spawn_ech_server(ech_acceptor(&public.leaf_identity, ECH_CONFIG, ECH_KEY), 1).await;
    let result = craftls_ech_attempt(address, &roots, retry.bytes(), None).await;
    assert!(matches!(
        result,
        Err(ResidentEchHandshakeError::Rejected(_))
    ));
    assert_eq!(
        finish_boring_ech_retry_result(result, "test").unwrap_err(),
        "test ECH rejected after one authenticated retry"
    );
    server.await.unwrap();
}

#[cfg(feature = "experiment-rustls-tcp")]
#[tokio::test]
async fn craftls_insecure_ech_accepts_the_configured_key_and_rejects_retry() {
    let identity = test_identity();
    let policy = ResidentTlsPolicy {
        server_name: INNER_NAME.into(),
        alpn: Vec::new(),
        verification: ResidentPeerVerificationPolicy::ExplicitInsecure,
        session: ResidentTlsSessionPolicy::ProviderManagedNoEarlyData,
    };
    let profile = Some(rustls::client::ClientHelloProfile::Chrome152);
    let configured = STANDARD.decode(ECH_CONFIG_LIST).unwrap();
    let (address, server) = spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG, ECH_KEY), 1).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let tls = rustls_tcp::connect_ech(
        &policy,
        None,
        AsyncResidentTcpStream::new(tcp, None),
        &configured,
        profile,
        None,
    )
    .await
    .unwrap();
    assert!(matches!(tls.engine, AsyncVlessTlsEngine::Rustls { .. }));
    server.await.unwrap();

    let (address, server) =
        spawn_ech_server(ech_acceptor(&identity, ECH_CONFIG_2, ECH_KEY_2), 1).await;
    let tcp = TcpStream::connect(address).await.unwrap();
    let result = rustls_tcp::connect_ech(
        &policy,
        None,
        AsyncResidentTcpStream::new(tcp, None),
        &configured,
        profile,
        None,
    )
    .await;
    assert!(
        matches!(result, Err(ResidentEchHandshakeError::Failed(detail)) if detail.contains("unauthenticated retry"))
    );
    server.await.unwrap();
}

#[cfg(feature = "experiment-rustls-tcp")]
#[tokio::test]
async fn craftls_ech_loopback_rejects_unauthenticated_retry_configs() {
    let stale = STANDARD.decode(ECH_CONFIG_LIST).unwrap();
    let chain = signed_tls_certificate_chain(INNER_NAME, TestCertificateValidity::Current).unwrap();
    for (trusted, profile) in [
        (false, None),
        (true, None),
        (false, Some(rustls::client::ClientHelloProfile::Chrome132)),
        (true, Some(rustls::client::ClientHelloProfile::Chrome132)),
    ] {
        let (address, server) = spawn_ech_server(
            ech_acceptor(&chain.leaf_identity, ECH_CONFIG_2, ECH_KEY_2),
            1,
        )
        .await;
        let mut roots = rustls::RootCertStore::empty();
        if trusted {
            roots
                .add(chain.root_certificate.to_der().unwrap().into())
                .unwrap();
        }
        let result = craftls_ech_attempt(address, &roots, &stale, profile).await;
        let Err(ResidentEchHandshakeError::Failed(error)) = result else {
            panic!("expected ECH certificate failure, got {result:?}");
        };
        let expected = if trusted {
            "certificate not valid for name \"ech.com\""
        } else {
            "UnknownIssuer"
        };
        assert!(error.contains(expected), "{error}");
        server.await.unwrap();
    }
}

#[cfg(feature = "experiment-rustls-tcp")]
#[test]
fn verified_resident_ech_redials_once_and_delivers_data() {
    super::rustls_tests::run_with_system_ca(
        concat!(
            module_path!(),
            "::verified_resident_ech_redials_once_and_delivers_data"
        ),
        run_resident_ech_exchange,
    );
}

#[cfg(feature = "experiment-rustls-tcp")]
fn run_resident_ech_exchange(ca_path: std::path::PathBuf) {
    use dae_outbound_stream::shared_transport::resolve_utls_client_hello_id;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let public = signed_tls_certificate_chain("ech.com", TestCertificateValidity::Current).unwrap();
    let inner = signed_tls_certificate_chain(INNER_NAME, TestCertificateValidity::Current).unwrap();
    std::fs::write(
        ca_path,
        [public.root_pem().unwrap(), inner.root_pem().unwrap()].concat(),
    )
    .unwrap();

    let mut proxy = utls_template_boring::capture_tests::test_tls_proxy(
        &resolve_utls_client_hello_id("chrome").unwrap(),
    );
    proxy.server_name = INNER_NAME.into();
    proxy.ech = Some(dae_resident_model::ResidentEchPlan::new(
        EchConfigList::parse_base64(ECH_CONFIG_LIST).unwrap(),
    ));
    let rejector = ech_acceptor(&public.leaf_identity, ECH_CONFIG_2, ECH_KEY_2);
    let acceptor = ech_acceptor(&inner.leaf_identity, ECH_CONFIG_2, ECH_KEY_2);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            time::timeout(std::time::Duration::from_secs(5), async {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let address = listener.local_addr().unwrap();
                for fingerprint in [None, Some("chrome_132"), Some("chrome_152")] {
                    proxy.utls_fingerprint = fingerprint.map(|name| {
                        let fingerprint = resolve_utls_client_hello_id(name).unwrap();
                        utls_template_boring::capture_tests::test_tls_proxy(&fingerprint)
                            .utls_fingerprint
                            .unwrap()
                    });
                    proxy.materialize_execution();
                    let endpoint = ResidentXhttpEndpointPlan::from_proxy(&proxy);
                    for xhttp in [false, true] {
                        let peer = async {
                            let (tcp, _) = listener.accept().await.unwrap();
                            let _ = tokio_boring::accept(&rejector, tcp).await;
                            let (tcp, _) = listener.accept().await.unwrap();
                            let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
                            assert!(tls.ssl().ech_accepted());
                            let mut data = [0; 4];
                            tls.read_exact(&mut data).await.unwrap();
                            tls.write_all(&data).await.unwrap();
                        };
                        let dial = async {
                            let mut client = if xhttp {
                                open_async_xhttp_endpoint_tls_client_at_candidates(
                                    &endpoint,
                                    &[address],
                                    0,
                                    false,
                                )
                                .await
                            } else {
                                open_async_vless_tls_client_with_flow_at_candidates(
                                    &proxy,
                                    &[address],
                                    0,
                                    false,
                                )
                                .await
                            }
                            .unwrap();
                            assert!(matches!(client.engine, AsyncVlessTlsEngine::Rustls { .. }));
                            client.write_all(b"ping").await.unwrap();
                            let mut data = [0; 4];
                            client.read_exact(&mut data).await.unwrap();
                            assert_eq!(&data, b"ping");
                        };
                        tokio::join!(peer, dial);
                    }
                }
            })
            .await
            .unwrap();
        });
}
