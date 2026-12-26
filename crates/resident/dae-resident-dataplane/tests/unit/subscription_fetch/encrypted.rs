use super::*;
use base64::Engine;
use dae_outbound::shared_transport::test_support::{
    TestCertificateValidity, quic_server_config, quic_server_endpoint, signed_tls_certificate_chain,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;

const SERVER: &str = "resolver.fixture.invalid";
const TARGET: &str = "same.invalid";

#[test]
fn subscription_dns_encrypted_servers_and_bootstrap_stay_separate() {
    // The CA is private to the child. Do not change trust for concurrent tests.
    const CHILD: &str = "DAE_SUBSCRIPTION_DNS_TEST_ROOT";
    if let Some(path) = std::env::var_os(CHILD) {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                tokio::time::timeout(
                    Duration::from_secs(15),
                    exercise(std::path::Path::new(&path)),
                )
                .await
                .unwrap()
            });
        return;
    }
    let path = std::env::temp_dir().join(format!(
        "subscription-dns-{}-{:016x}.pem",
        std::process::id(),
        fastrand::u64(..)
    ));
    let test = concat!(
        module_path!(),
        "::subscription_dns_encrypted_servers_and_bootstrap_stay_separate"
    );
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test.split_once("::").unwrap().1, "--nocapture"])
        .env(CHILD, &path)
        .env("SSL_CERT_FILE", &path)
        .env_remove("DAE_TLS_TRUST_METADATA_FILE")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{}\\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn answer(query: &[u8], name: &str, ip: [u8; 4]) -> Vec<u8> {
    let mut qname = vec![];
    dae_dns::encode_dns_name_into(&mut qname, name).unwrap();
    let end = 12 + qname.len();
    assert_eq!(&query[12..end], qname);
    let mut reply = query[..end + 4].to_vec();
    reply[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    reply[6..12].fill(0);
    if query[end + 1] == 1 {
        reply[7] = 1;
        reply.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        reply.extend(ip);
    } else {
        assert_eq!(query[end + 1], 28)
    }
    reply
}

fn http_response(path: &str, marker: u8) -> Vec<u8> {
    let raw = path.strip_prefix("/private/query?dns=").unwrap();
    let query = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .unwrap();
    answer(&query, TARGET, [192, 0, 2, marker])
}

async fn tcp_exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut io: S,
    marker: u8,
) {
    while let Ok(n) = io.read_u16().await {
        let mut wire = vec![0; n.into()];
        io.read_exact(&mut wire).await.unwrap();
        let response = answer(&wire, TARGET, [192, 0, 2, marker]);
        io.write_u16(response.len() as u16).await.unwrap();
        io.write_all(&response).await.unwrap();
        io.flush().await.unwrap();
    }
}

async fn exercise(path: &std::path::Path) {
    let chain = signed_tls_certificate_chain(SERVER, TestCertificateValidity::Current).unwrap();
    std::fs::write(path, chain.root_pem()).unwrap();
    let id = chain.leaf_identity;
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = bootstrap.local_addr().unwrap();
    let bootstrap_task = tokio::spawn(async move {
        let mut buf = [0; 2048];
        loop {
            let (n, peer) = bootstrap.recv_from(&mut buf).await.unwrap();
            bootstrap
                .send_to(&answer(&buf[..n], SERVER, [127, 0, 0, 1]), peer)
                .await
                .unwrap();
        }
    });
    let endpoint = |scheme: &str, port: u16, path: &str| {
        format!("{scheme}://{SERVER}:{port}{path}")
            .parse::<DedicatedDns>()
            .unwrap()
            .bind(Some(address))
            .unwrap()
    };
    let node = |dns: DedicatedDns| async move {
        let resolver = node_resolver(&dns.execution_key()).unwrap();
        dae_resident_transport::resolve_node_candidates(
            "same.invalid:443",
            Some(resolver),
            Duration::from_secs(5),
            "probe",
        )
        .await
        .unwrap()
    };
    for (scheme, marker) in [("https", 11), ("tls", 22), ("tcp", 33)] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![id.certificate_der().into()],
            rustls::pki_types::PrivatePkcs8KeyDer::from(id.private_key.serialize_der()).into(),
        )
        .unwrap();
        if scheme == "https" {
            server.alpn_protocols = vec![b"http/1.1".to_vec()]
        }
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let task = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if scheme == "tcp" {
                        return tcp_exchange(socket, marker).await;
                    }
                    let mut tls = acceptor.accept(socket).await.unwrap();
                    assert_eq!(tls.get_ref().1.server_name(), Some(SERVER));
                    if scheme == "tls" {
                        return tcp_exchange(tls, marker).await;
                    }
                    let mut head = vec![];
                    while !head.ends_with(b"\r\n\r\n") {
                        head.push(tls.read_u8().await.unwrap());
                    }
                    let head = String::from_utf8(head).unwrap();
                    let body = http_response(head.split_whitespace().nth(1).unwrap(), marker);
                    tls.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
                    tls.write_all(&body).await.unwrap();
                    tls.shutdown().await.unwrap();
                });
            }
        });
        let dns = endpoint(
            scheme,
            port,
            if scheme == "https" {
                "/private/query"
            } else {
                ""
            },
        );
        let result = if scheme == "https" {
            resolve_subscription_host(TARGET, 443, dns).await.unwrap()
        } else {
            node(dns).await
        };
        assert_eq!(result, [SocketAddr::from(([192, 0, 2, marker], 443))]);
        task.abort();
    }
    for (scheme, alpn, marker) in [("quic", "doq", 44), ("h3", "h3", 55)] {
        let config = quic_server_config(
            &id,
            &[alpn.as_bytes().to_vec()],
            Arc::new(quinn::TransportConfig::default()),
        )
        .unwrap();
        let server = quic_server_endpoint(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let dns = endpoint(
            scheme,
            server.local_addr().unwrap().port(),
            if scheme == "h3" { "/private/query" } else { "" },
        );
        let task = tokio::spawn(async move {
            while let Some(incoming) = server.accept().await {
                tokio::spawn(async move {
                    let connection = incoming.await.unwrap();
                    if scheme == "quic" {
                        while let Ok((mut tx, mut rx)) = connection.accept_bi().await {
                            let wire = rx.read_to_end(65537).await.unwrap();
                            let body = answer(&wire[2..], TARGET, [192, 0, 2, marker]);
                            tx.write_all(&(body.len() as u16).to_be_bytes())
                                .await
                                .unwrap();
                            tx.write_all(&body).await.unwrap();
                            tx.finish().unwrap();
                        }
                    } else {
                        let mut conn: h3::server::Connection<_, bytes::Bytes> =
                            h3::server::Connection::new(h3_quinn::Connection::new(connection))
                                .await
                                .unwrap();
                        while let Ok(Some(req)) = conn.accept().await {
                            let (request, mut stream) = req.resolve_request().await.unwrap();
                            let body = http_response(
                                request.uri().path_and_query().unwrap().as_str(),
                                marker,
                            );
                            stream
                                .send_response(
                                    http::Response::builder()
                                        .header("content-type", "application/dns-message")
                                        .body(())
                                        .unwrap(),
                                )
                                .await
                                .unwrap();
                            stream.send_data(body.into()).await.unwrap();
                            stream.finish().await.unwrap();
                        }
                    }
                });
            }
        });
        assert_eq!(
            node(dns).await,
            [SocketAddr::from(([192, 0, 2, marker], 443))]
        );
        task.abort();
    }
    assert!(!bootstrap_task.is_finished());
    bootstrap_task.abort();
}
