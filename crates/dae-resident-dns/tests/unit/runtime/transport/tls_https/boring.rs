use super::*;
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use std::{path::Path, process::Command, time::Duration};
use tokio::net::TcpListener;

#[test]
fn dns_tls_uses_current_roots_and_preserves_wire_alpn() {
    const FIXTURE: &str = "DAE_TEST_DNS_CA";
    if let Some(path) = std::env::var_os(FIXTURE) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exchange(Path::new(&path)));
        return;
    }
    let path = std::env::temp_dir().join(format!(
        "dae-dns-tls-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..),
    ));
    let name = concat!(
        module_path!(),
        "::dns_tls_uses_current_roots_and_preserves_wire_alpn"
    );
    let (_, name) = name.split_once("::").unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(FIXTURE, &path)
        .env("SSL_CERT_FILE", &path)
        .env_remove("DAE_TLS_TRUST_METADATA_FILE")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

async fn exchange(ca_path: &Path) {
    let upstream = super::tests::h2_test_upstream();
    let chain =
        signed_tls_certificate_chain(&upstream.target.host, TestCertificateValidity::Current)
            .unwrap();
    let replacement =
        signed_tls_certificate_chain(&upstream.target.host, TestCertificateValidity::Current)
            .unwrap();
    std::fs::write(ca_path, chain.root_pem().unwrap()).unwrap();
    let for_alpn = |protocols: &[&str]| {
        boring_context_for_authority(protocols, &upstream.target.authority, &upstream.target.host)
    };
    let initial = for_alpn(&["h2"]).unwrap();
    assert!(Arc::ptr_eq(&initial, &for_alpn(&["h2"]).unwrap()));
    assert!(!Arc::ptr_eq(&initial, &for_alpn(&["http/1.1"]).unwrap()));
    assert!(!Arc::ptr_eq(
        &initial,
        &boring_context_for_authority(&["h2"], "other.test:8443", &upstream.target.host).unwrap()
    ));
    let identity = chain.leaf_identity;
    let acceptor = dae_outbound::shared_transport::test_support::tls13_acceptor(
        &identity,
        &[b"h2".to_vec(), b"http/1.1".to_vec()],
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    time::timeout(Duration::from_secs(8), async {
        for (alpn, resumed) in [
            (None, false),
            (Some("http/1.1"), false),
            (Some("h2"), false),
            (Some("h2"), true),
        ] {
            let protocols = alpn.as_slice();
            let peer = async {
                let (tcp, _) = listener.accept().await.unwrap();
                let mut tls = tokio_boring::accept(&acceptor, tcp).await.unwrap();
                assert_eq!(tls.ssl().selected_alpn_protocol(), alpn.map(str::as_bytes));
                let mut payload = [0; 4];
                tls.read_exact(&mut payload).await.unwrap();
                tls.write_all(&payload).await.unwrap();
                tls.flush().await.unwrap();
            };
            let dial = async {
                let tcp = TokioTcpStream::connect(address).await.unwrap();
                let context = ProxyDnsRequestContext::from_timeout(Duration::from_secs(2));
                let ResidentDnsTlsStream::Boring(mut tls) =
                    open_dns_boring_tls_stream_async(&upstream, tcp, protocols, context)
                        .await
                        .unwrap();
                assert_eq!(tls.ssl().selected_alpn_protocol(), alpn.map(str::as_bytes));
                assert_eq!(tls.ssl().session_reused(), resumed);
                tls.write_all(b"ping").await.unwrap();
                tls.flush().await.unwrap();
                let mut payload = [0; 4];
                tls.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"ping");
            };
            tokio::join!(peer, dial);
        }
        std::fs::write(ca_path, replacement.root_pem().unwrap()).unwrap();
        dae_tls::refresh_system_ca_snapshot().unwrap();
        assert!(!Arc::ptr_eq(&initial, &for_alpn(&["h2"]).unwrap()));
        let peer = async {
            let (tcp, _) = listener.accept().await.unwrap();
            assert!(tokio_boring::accept(&acceptor, tcp).await.is_err());
        };
        let dial = async {
            let tcp = TokioTcpStream::connect(address).await.unwrap();
            let context = ProxyDnsRequestContext::from_timeout(Duration::from_secs(2));
            let result = open_dns_boring_tls_stream_async(&upstream, tcp, &["h2"], context).await;
            assert!(
                matches!(result,Err(error) if error.contains("connect DNS BoringSSL upstream"))
            );
        };
        tokio::join!(peer, dial);
    })
    .await
    .unwrap();
}
