use super::*;
#[path = "subscription_fetch/encrypted.rs"]
mod encrypted;
use std::net::SocketAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[test]
fn basic_socks_proxy_fetch_uses_no_transport_owner_and_returns_response() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let upstream = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let upstream_address = upstream.local_addr().unwrap();
        let upstream_task = tokio::spawn(serve_http_response(upstream));

        let socks = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let socks_address = socks.local_addr().unwrap();
        let socks_task = tokio::spawn(serve_socks_connect(socks));
        let config = parse_proxy_fetch_config(socks_address);
        let plan = build_resident_dataplane_plan(&config).unwrap();
        let binding = plan.default_proxy_binding().unwrap();
        assert!(ControlTransportOwnerRequirements::from_binding(&binding).is_empty());

        let url = url::Url::parse(&format!("http://{upstream_address}/subscription")).unwrap();
        let request = format!(
            "GET /subscription HTTP/1.1\r\nHost: {upstream_address}\r\nConnection: close\r\n\r\n"
        );
        let response = fetch_http_url_via_default_proxy_async(
            &config,
            &url,
            false,
            request.as_bytes(),
            4_096,
            std::future::pending::<()>(),
        )
        .await
        .unwrap();

        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(b"fixture-body"));
        upstream_task.await.unwrap();
        socks_task.await.unwrap();
    });
}

fn parse_proxy_fetch_config(socks_address: SocketAddr) -> Config {
    let source = format!(
        r#"
        global {{
            lan_interface: daerust0
        }}
        node {{
            proxy_node: 'socks5://{socks_address}'
        }}
        group {{
            proxy {{
                filter: name(proxy_node)
                policy: fixed(0)
            }}
        }}
        routing {{
            fallback: proxy
        }}
        "#
    );
    let sections = ::config::parser::parse_config(&source).unwrap();
    ::config::schema::build_config(&sections).unwrap()
}

async fn serve_http_response(listener: TcpListener) {
    let (mut stream, _) = listener.accept().await.unwrap();
    read_http_head(&mut stream).await;
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nConnection: close\r\n\r\nfixture-body",
        )
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
}

async fn serve_socks_connect(listener: TcpListener) {
    let (mut client, _) = listener.accept().await.unwrap();
    let target = accept_socks_target(&mut client).await;
    let mut upstream = TcpStream::connect(target).await.unwrap();
    client
        .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
        .await
        .unwrap();
    tokio::io::copy_bidirectional(&mut client, &mut upstream)
        .await
        .unwrap();
}

async fn accept_socks_target(client: &mut TcpStream) -> String {
    let mut greeting = [0_u8; 2];
    client.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting[0], 5);
    let mut methods = vec![0_u8; usize::from(greeting[1])];
    client.read_exact(&mut methods).await.unwrap();
    assert!(methods.contains(&0));
    client.write_all(&[5, 0]).await.unwrap();

    let mut request = [0_u8; 4];
    client.read_exact(&mut request).await.unwrap();
    assert_eq!(&request[..3], &[5, 1, 0]);
    read_socks_target(client, request[3]).await
}

async fn read_socks_target(stream: &mut TcpStream, address_type: u8) -> String {
    let host = match address_type {
        1 => {
            let mut address = [0_u8; 4];
            stream.read_exact(&mut address).await.unwrap();
            std::net::Ipv4Addr::from(address).to_string()
        }
        3 => {
            let length = stream.read_u8().await.unwrap();
            let mut address = vec![0_u8; usize::from(length)];
            stream.read_exact(&mut address).await.unwrap();
            String::from_utf8(address).unwrap()
        }
        4 => {
            let mut address = [0_u8; 16];
            stream.read_exact(&mut address).await.unwrap();
            format!("[{}]", std::net::Ipv6Addr::from(address))
        }
        other => panic!("unsupported SOCKS address type {other}"),
    };
    let port = stream.read_u16().await.unwrap();
    format!("{host}:{port}")
}

async fn read_http_head(stream: &mut TcpStream) {
    let mut request = Vec::new();
    while !request.ends_with(b"\r\n\r\n") {
        request.push(stream.read_u8().await.unwrap());
    }
    assert!(request.starts_with(b"GET /subscription HTTP/1.1\r\n"));
}

#[test]
fn subscription_dns_probe_identity_follows_active_and_standalone_plans() {
    use stream::link_identity::node_execution_key;
    let mut config = parse_proxy_fetch_config("127.0.0.1:1080".parse().unwrap());
    let link = "socks5://proxy.invalid:1080";
    config.node = vec![format!("proxy_node:{link}")];
    let a: SocketAddr = "127.0.0.1:5353".parse().unwrap();
    let b = "127.0.0.2:5353".parse().unwrap();
    config
        .link_dns
        .nodes
        .insert("proxy_node".into(), a.to_string().parse().unwrap());
    let active = build_resident_dataplane_plan(&config)
        .unwrap()
        .default_proxy_binding()
        .unwrap();
    assert_eq!(active.plan().node_dns, Some(NodeDns::Udp(a)));
    let keys = [a, b].map(|dns| node_execution_key(link.to_owned(), Some(&dns.to_string())));
    let plans = plan::build_resident_manual_probe_plans_for_helper(&config, &keys);
    let [first, second] = keys.each_ref().map(|key| plans[key].as_ref().unwrap());
    assert_eq!(first.binding.plan().node_dns, Some(NodeDns::Udp(a)));
    assert_eq!(second.binding.plan().node_dns, Some(NodeDns::Udp(b)));
    assert_ne!(first.link_hash, second.link_hash);
    assert_ne!(first.execution_identity, second.execution_identity);
    assert_eq!(
        first.binding.plan().graph_link_hash,
        active.plan().graph_link_hash
    );
}

async fn subscription_dns(host: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        for _ in 0..2 {
            let mut packet = [0; 512];
            let (n, peer) = socket.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[13..13 + host.len()], host.as_bytes());
            let mut response = packet[..n].to_vec();
            response[2..4].copy_from_slice(&[0x81, 0x80]);
            if packet[n - 3] == 1 {
                response[7] = 1;
                if host == "feed" {
                    response[7] = 2;
                    response.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 192, 0, 2, 5]);
                }
                response.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 127, 0, 0, 1]);
            }
            socket.send_to(&response, peer).await.unwrap();
        }
    });
    (addr, task)
}

#[tokio::test]
async fn subscription_dns_proxy_uses_two_separate_resolvers_and_original_host() {
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = socks.local_addr().unwrap();
    let mut config = parse_proxy_fetch_config(proxy);
    config.node = vec![format!(
        "proxy_node:socks5://proxy.invalid:{}",
        proxy.port()
    )];
    let (node, nt) = subscription_dns("proxy").await;
    let (fetch, ft) = subscription_dns("feed").await;
    config
        .link_dns
        .nodes
        .insert("proxy_node".into(), node.to_string().parse().unwrap());
    let st = tokio::spawn(async move {
        let (mut first, _) = socks.accept().await.unwrap();
        assert_eq!(
            accept_socks_target(&mut first).await,
            format!("192.0.2.5:{port}")
        );
        first
            .write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        drop(first);
        serve_socks_connect(socks).await;
    });
    let ht = tokio::spawn(async move {
        let (mut stream, _) = upstream.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        assert!(
            String::from_utf8(request)
                .unwrap()
                .contains("Host: feed.invalid")
        );
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        stream.shutdown().await.unwrap();
    });
    let url = url::Url::parse(&format!("http://feed.invalid:{port}/subscription")).unwrap();
    let response = fetch_http_url_via_default_proxy_with_dns_async(
        &config,
        &url,
        false,
        Some(fetch.to_string().parse().unwrap()),
        b"GET /subscription HTTP/1.1\r\nHost: feed.invalid\r\nConnection: close\r\n\r\n",
        4096,
        std::future::pending(),
    )
    .await
    .unwrap();
    assert!(response.ends_with(b"ok"));
    for task in [nt, ft, st, ht] {
        task.await.unwrap();
    }
}

#[tokio::test]
async fn subscription_dns_exhaustion_and_cancellation_never_fall_back_to_hostname() {
    for cancel in [false, true] {
        let socks = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = parse_proxy_fetch_config(socks.local_addr().unwrap());
        let (fetch, dns_task) = subscription_dns("feed").await;
        let url = url::Url::parse("http://feed.invalid/subscription").unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = async {
            for (expected, status) in [("192.0.2.5:80", 5), ("127.0.0.1:80", 4)] {
                let (mut stream, _) = socks.accept().await.unwrap();
                assert_eq!(accept_socks_target(&mut stream).await, expected);
                if cancel {
                    tx.send(()).unwrap();
                    assert_eq!(stream.read(&mut [0; 1]).await.unwrap(), 0);
                    return;
                }
                stream
                    .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
                    .await
                    .unwrap();
            }
        };
        let fetch = fetch_http_url_via_default_proxy_with_dns_async(
            &config,
            &url,
            false,
            Some(fetch.to_string().parse().unwrap()),
            b"GET /subscription HTTP/1.1\r\nHost: feed.invalid\r\nConnection: close\r\n\r\n",
            4096,
            async {
                if rx.await.is_err() {
                    std::future::pending::<()>().await;
                }
            },
        );
        let ((), result) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(server, fetch)
        })
        .await
        .unwrap();
        let err = result.unwrap_err();
        if cancel {
            assert_eq!(err, "subscription proxy fetch cancelled");
        } else {
            assert!(err.contains("server failure reply: 4"), "{err}");
        }
        dns_task.await.unwrap();
    }
}
