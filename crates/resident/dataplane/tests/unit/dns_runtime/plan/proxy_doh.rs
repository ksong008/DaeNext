// Exercise ALPN and stream lifetime through the real loopback SOCKS5 bridge.
use super::*;
use crate::dns_runtime_tests::transport::test_support::Socks5TcpRelay;
use ::protocols::shared_transport::test_support::{
    TestCertificateValidity, signed_tls_certificate_chain,
};
use base64::Engine;
use bytes::Bytes;
use tokio::net::TcpListener;

const HOST: &str = "doh-proxy.fixture.invalid";
#[test]
fn proxy_alpn_reuse_reconnect_and_stream_isolation() {
    let test = concat!(
        module_path!(),
        "::proxy_alpn_reuse_reconnect_and_stream_isolation"
    );
    isolated_ca(test, run);
}

pub(super) fn isolated_ca<F>(test: &str, run: F)
where
    F: for<'a> AsyncFnOnce(&'a Path),
{
    const CHILD: &str = "DAE_PROXY_DOH_TEST_CA";
    if let Some(p) = std::env::var_os(CHILD) {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(3)
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                time::timeout(Duration::from_secs(16), run(Path::new(&p)))
                    .await
                    .unwrap()
            });
        return;
    }
    let path = std::env::temp_dir().join(format!(
        "doh-proxy-{}-{}.pem",
        std::process::id(),
        fastrand::u64(..)
    ));
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test.split_once("::").unwrap().1, "--nocapture"])
        .env(CHILD, &path)
        .env("SSL_CERT_FILE", &path)
        .env_remove("DAE_TLS_TRUST_METADATA_FILE")
        .output()
        .unwrap();
    let _ = std::fs::remove_file(path);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("1 passed"),
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn reply(uri: &str) -> Vec<u8> {
    let raw = uri.split("dns=").nth(1).unwrap();
    let query = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(raw)
        .unwrap();
    assert_eq!(query.len(), 128);
    let end = DnsPacketView::parse(&query).unwrap().answer_offset();
    let mut r = query[..end].to_vec();
    r[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    r[6..12].fill(0);
    r[7] = 1;
    r.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, 123]);
    r
}
fn respond(mut stream: h2::server::SendResponse<Bytes>, uri: &str) {
    let head = http::Response::builder()
        .status(200)
        .header("content-type", "application/dns-message")
        .body(())
        .unwrap();
    stream
        .send_response(head, false)
        .unwrap()
        .send_data(Bytes::from(reply(uri)), true)
        .unwrap();
}
async fn run(path: &Path) {
    let cert = signed_tls_certificate_chain(HOST, TestCertificateValidity::Current).unwrap();
    std::fs::write(path, cert.root_pem()).unwrap();
    let id = cert.leaf_identity;
    for h2 in [false, true] {
        let relay = Socks5TcpRelay::start().await;
        let relay_b = Socks5TcpRelay::start().await;
        let (waiting, ready) = tokio::sync::oneshot::channel();
        let (cancellable, cancel) = tokio::sync::oneshot::channel();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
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
        server.alpn_protocols = vec![if h2 {
            b"h2".to_vec()
        } else {
            b"http/1.1".to_vec()
        }];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let peer = tokio::spawn(async move {
            let tls = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            if !h2 {
                // Hold the second handshake until a third tunnel arrives.
                let mut peers = vec![tls];
                for round in 0..2 {
                    if round == 1 {
                        let a = listener.accept().await.unwrap().0;
                        let b = listener.accept().await.unwrap().0;
                        peers.push(acceptor.accept(a).await.unwrap());
                        peers.push(acceptor.accept(b).await.unwrap());
                    }
                    for mut tls in peers.drain(..) {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            head.push(tls.read_u8().await.unwrap());
                        }
                        let body = reply(
                            std::str::from_utf8(&head)
                                .unwrap()
                                .split_whitespace()
                                .nth(1)
                                .unwrap(),
                        );
                        tls.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).as_bytes()).await.unwrap();
                        tls.write_all(&body).await.unwrap();
                        tls.shutdown().await.unwrap();
                    }
                }
                return;
            }
            let mut server = h2::server::handshake(tls).await.unwrap();
            let mut requests = Vec::new();
            for _ in 0..15 {
                requests.push(server.accept().await.unwrap().unwrap());
            }
            for (req, s) in requests.into_iter().rev() {
                respond(s, &req.uri().to_string());
            }
            let (_, mut failed) = server.accept().await.unwrap().unwrap();
            failed.send_reset(h2::Reason::CANCEL);
            let (req, s) = server.accept().await.unwrap().unwrap();
            respond(s, &req.uri().to_string());
            // Drop the physical connection before sending response headers.
            let _lost = server.accept().await.unwrap().unwrap();
            drop(server);
            drop(_lost);
            let tls = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut replacement = h2::server::handshake(tls).await.unwrap();
            let (req, s) = replacement.accept().await.unwrap().unwrap();
            respond(s, &req.uri().to_string());
            // The replacement still carries A. Hold that stream until
            // a new DNS route B establishes its own TLS connection.
            let (req_a, stream_a) = replacement.accept().await.unwrap().unwrap();
            waiting.send(()).unwrap();
            let tls_b = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut other = h2::server::handshake(tls_b).await.unwrap();
            let (req_b, stream_b) = other.accept().await.unwrap().unwrap();
            respond(stream_b, &req_b.uri().to_string());
            respond(stream_a, &req_a.uri().to_string());
            replacement.graceful_shutdown();
            let retired =
                tokio::spawn(async move { while replacement.accept().await.is_some() {} });
            let _cancelled = other.accept().await.unwrap().unwrap();
            cancellable.send(()).unwrap();
            let (last, stream) = other.accept().await.unwrap().unwrap();
            respond(stream, &last.uri().to_string());
            let mut silent = Vec::new();
            for _ in 0..3 {
                silent.push(other.accept().await.unwrap().unwrap());
            }
            let tls = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut fresh = h2::server::handshake(tls).await.unwrap();
            let (req, stream) = fresh.accept().await.unwrap().unwrap();
            respond(stream, &req.uri().to_string());
            let _ = time::timeout(Duration::from_secs(2), fresh.accept()).await;
            retired.await.unwrap();
        });
        let config_for = |proxy: SocketAddr| {
            parse_config(&format!(
                "global {{ lan_interface: daerust0 }}\nnode {{\n n: 'socks5://{}'\n}}\ngroup {{\n proxy {{\n filter: name(n)\n policy: fixed(0)\n }}\n}}\nrouting {{\n fallback: proxy\n}}\ndns {{\n upstream {{\n main: 'https://{HOST}:{}/dns-query'\n }}\n routing {{\n request {{\n fallback: main\n }}\n }}\n}}",
                proxy,
                addr.port()
            ))
        };
        let config = config_for(relay.address());
        let (router, mut u, _) = dns_upstream_router_for_config(&config);
        u.target.literal_addr = Some(addr);
        let mut p = test_dns_plan_with_router(&config, router);
        p.forwarders = Arc::new(test_resident_dns_forwarder_cache());
        let via = async |p: &ResidentDnsPlan, i: u16| {
            let query = build_dns_query_packet(i, "proxy.example", 1).unwrap();
            let response = forward_dns_to_upstream_async(
                &u,
                &query,
                p,
                &p.forwarders,
                ProxyDnsRequestContext::from_timeout(if (23..=25).contains(&i) {
                    Duration::from_millis(230)
                } else {
                    Duration::from_secs(3)
                }),
            )
            .await?;
            validate_dns_response_for_request(
                &DnsPacketView::parse(&query).unwrap(),
                &response,
                true,
            )
            .unwrap();
            Ok::<_, resolver::runtime::transport::error::ResidentDnsTransportError>(())
        };
        let send = |id| via(&p, id);
        if h2 {
            futures_util::future::try_join_all((1..=15).map(&send))
                .await
                .unwrap();
            assert_eq!(relay.connections(), 1);
            assert!(send(16).await.is_err());
            send(17).await.unwrap();
            assert_eq!(relay.connections(), 1);
            send(18).await.unwrap();
            assert_eq!(relay.connections(), 2);
            let cfg_b = config_for(relay_b.address());
            let (router_b, _, _) = dns_upstream_router_for_config(&cfg_b);
            let mut b = test_dns_plan_with_router(&cfg_b, router_b);
            b.forwarders = p.forwarders.clone();
            let (old, new) = tokio::join!(send(19), async {
                ready.await.unwrap();
                via(&b, 20).await
            });
            old.unwrap();
            new.unwrap();
            tokio::select! {
                _=via(&b,21)=>panic!("server held this stream"),
                result=cancel=>result.unwrap(),
            }
            via(&b, 22).await.unwrap();
            assert_eq!(relay.connections(), 2);
            assert_eq!(relay_b.connections(), 1);
            for i in 23..=25 {
                assert!(via(&b, i).await.is_err());
                assert_eq!(relay_b.connections(), 1);
            }
            via(&b, 26).await.unwrap();
            assert_eq!(relay_b.connections(), 2);
        } else {
            send(1).await.unwrap();
            tokio::try_join!(send(2), send(3)).unwrap();
            assert_eq!(relay.connections(), 3);
        }
        p.shutdown_forwarders(time::Instant::now() + Duration::from_secs(2))
            .await;
        peer.await.unwrap();
    }
}
