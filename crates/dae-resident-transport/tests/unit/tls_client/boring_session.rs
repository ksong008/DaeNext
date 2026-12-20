use std::time::Duration;

use boring::ssl::{SslAcceptor, SslOptions};
use dae_outbound::shared_transport::test_support::{TestTlsIdentity, self_signed_tls_identity};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::*;

fn test_identity() -> TestTlsIdentity {
    self_signed_tls_identity(&["localhost"]).unwrap()
}

fn tls13_acceptor(identity: &TestTlsIdentity) -> SslAcceptor {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    builder.set_certificate(&identity.certificate).unwrap();
    builder.set_private_key(&identity.private_key).unwrap();
    builder.check_private_key().unwrap();
    builder.set_session_cache_mode(SslSessionCacheMode::SERVER);
    builder
        .set_session_id_context(b"dae-resident-test")
        .unwrap();
    builder.clear_options(SslOptions::NO_TICKET);
    builder.build()
}

fn tls13_context_entry(identity: &TestTlsIdentity) -> ResidentBoringTlsContextEntry {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    builder
        .set_min_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    builder
        .set_max_proto_version(Some(SslVersion::TLS1_3))
        .unwrap();
    builder
        .cert_store_mut()
        .add_cert(identity.certificate.clone())
        .unwrap();
    ResidentBoringTlsContextEntry::build(builder, "test").unwrap()
}

async fn spawn_ticket_server(
    acceptor: SslAcceptor,
    connection_count: usize,
) -> (std::net::SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = Arc::new(acceptor);
    let task = tokio::spawn(async move {
        let mut connections = Vec::new();
        for _ in 0..connection_count {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = Arc::clone(&acceptor);
            connections.push(tokio::spawn(async move {
                let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
                tls.write_all(b"PING\n").await.unwrap();
                tls.flush().await.unwrap();
                let mut buffer = [0; 1];
                let _ = tls.read(&mut buffer).await;
            }));
        }
        for connection in connections {
            connection.await.unwrap();
        }
    });
    (address, task)
}

async fn connect_once(
    entry: &ResidentBoringTlsContextEntry,
    address: std::net::SocketAddr,
    key: ResidentBoringTlsSessionKey,
) -> tokio_boring::SslStream<TcpStream> {
    let tcp = TcpStream::connect(address).await.unwrap();
    let config = entry.configure().unwrap();
    entry
        .connect(config, key, "localhost", tcp)
        .await
        .unwrap_or_else(|error| panic!("TLS handshake failed: {error}"))
}

#[test]
fn session_key_partitions_server_name_and_ech_config() {
    let base = ResidentBoringTlsSessionKey::new("EXAMPLE.COM.");
    assert_eq!(base, ResidentBoringTlsSessionKey::new("example.com"));
    assert_ne!(base, ResidentBoringTlsSessionKey::new("other.example"));
    assert_ne!(
        base,
        ResidentBoringTlsSessionKey::with_ech_config_list("example.com", b"ech")
    );
    assert_ne!(
        ResidentBoringTlsSessionKey::with_ech_config_list("example.com", b"first"),
        ResidentBoringTlsSessionKey::with_ech_config_list("example.com", b"second")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn context_entry_resumes_bounds_and_clears_tls13_sessions() {
    let identity = test_identity();
    let entry = Arc::new(tls13_context_entry(&identity));
    let isolated_entry = tls13_context_entry(&identity);
    let (address, server) = spawn_ticket_server(tls13_acceptor(&identity), 3).await;
    let key = ResidentBoringTlsSessionKey::new("localhost");

    let mut first = connect_once(&entry, address, key.clone()).await;
    assert!(!first.ssl().session_reused());
    let mut payload = [0; 5];
    first.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"PING\n");
    time::timeout(Duration::from_secs(2), async {
        while entry.session_stats().entries == 0 {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(first);

    let second = connect_once(&entry, address, key.clone()).await;
    assert!(second.ssl().session_reused());
    drop(second);

    let isolated = connect_once(&isolated_entry, address, key.clone()).await;
    assert!(!isolated.ssl().session_reused());
    drop(isolated);
    server.await.unwrap();

    let stats = entry.session_stats();
    assert_eq!(stats.attempted, 1);
    assert_eq!(stats.reused, 1);
    assert_eq!(stats.rejected, 0);
    assert!(stats.stored >= 1);

    {
        let mut sessions = entry
            .sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let session = sessions.entries.values().next().unwrap().session.clone();
        for index in 0..RESIDENT_BORING_TLS_SESSION_CACHE_MAX_ENTRIES + 2 {
            sessions.store(
                ResidentBoringTlsSessionKey::new(&format!("host-{index}.example")),
                session.clone(),
            );
        }
        assert_eq!(
            sessions.entries.len(),
            RESIDENT_BORING_TLS_SESSION_CACHE_MAX_ENTRIES
        );
    }

    let cleared = entry.clear_sessions();
    assert_eq!(
        cleared.entries,
        RESIDENT_BORING_TLS_SESSION_CACHE_MAX_ENTRIES
    );
    assert_eq!(entry.session_stats().entries, 0);
}
