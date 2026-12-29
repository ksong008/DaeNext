//! End-to-end through the DNS router and a SOCKS5 UDP bridge. Accept four
//! streams before answering any of them, so serial operation cannot pass.
use super::*;
use crate::dns_runtime_tests::transport::test_support::Socks5UdpRelay;
use ::protocols::shared_transport::test_support::{
    TestCertificateValidity, boring_quic_server_config, boring_quic_server_endpoint,
    signed_tls_certificate_chain,
};
use base64::Engine;
use bytes::{Buf, Bytes};

const HOST: &str = "ecs-quic.fixture.invalid";

#[test]
fn proxy_quic_mixed_ecs_stream_reset_and_reconnect() {
    super::proxy_doh::isolated_ca(
        concat!(
            module_path!(),
            "::proxy_quic_mixed_ecs_stream_reset_and_reconnect"
        ),
        run,
    );
}

fn answer(query: &[u8]) -> Vec<u8> {
    let end = DnsPacketView::parse(query).unwrap().answer_offset();
    assert_eq!(query.len(), 128);
    assert_eq!(query[10..12], [0, 1]);
    let network = match query[13] {
        b'a' => [8, 8, 8],
        b'b' => [1, 1, 1],
        b'c' => [9, 9, 9],
        _ => panic!("unexpected question"),
    };
    let opt = &query[end + 11..];
    assert_eq!(&opt[..8], &[0, 8, 0, 7, 0, 1, 24, 0]);
    assert_eq!(opt[8..11], network);
    assert_eq!(opt[11..14], [0, 12, 0]);
    assert_eq!(usize::from(opt[14]), opt.len() - 15);
    assert!(opt[15..].iter().all(|&b| b == 0));
    let mut response = query[..end].to_vec();
    response[2..4].copy_from_slice(&0x8180u16.to_be_bytes());
    response[7] = 1;
    response.extend([
        192, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 192, 0, 2, network[0],
    ]);
    response.extend_from_slice(&query[end..]);
    response
}

async fn serve(connection: quinn::Connection, h3: bool, replacement: bool) {
    // First batch includes a stream reset. A subsequent query must still
    // carry its prefix on this same connection, before a deliberate close.
    let count = if replacement { 1 } else { 5 };
    if h3 {
        let mut server: ::h3::server::Connection<h3_quinn::Connection, Bytes> =
            ::h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .unwrap();
        let mut pending = Vec::new();
        for i in 0..count {
            let (req, mut stream) = server
                .accept()
                .await
                .unwrap()
                .unwrap()
                .resolve_request()
                .await
                .unwrap();
            let mut query = Vec::new();
            while let Some(mut buf) = stream.recv_data().await.unwrap() {
                query.extend_from_slice(&buf.copy_to_bytes(buf.remaining()));
            }
            if query.is_empty() {
                query = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(req.uri().query().unwrap().strip_prefix("dns=").unwrap())
                    .unwrap();
            }
            pending.push((query, stream));
            if !replacement && i < 3 {
                continue;
            }
            for (q, mut st) in pending.drain(..).rev() {
                let reply = answer(&q);
                if q[14] == b'x' {
                    st.stop_stream(::h3::error::Code::H3_REQUEST_CANCELLED);
                    continue;
                }
                st.send_response(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .body(())
                        .unwrap(),
                )
                .await
                .unwrap();
                st.send_data(Bytes::from(reply)).await.unwrap();
                st.finish().await.unwrap();
            }
        }
        let _ = server.accept().await;
    } else {
        let mut pending = Vec::new();
        for i in 0..count {
            let (send, mut recv) = connection.accept_bi().await.unwrap();
            let body = recv.read_to_end(65537).await.unwrap();
            assert_eq!(&body[..4], &[0, 128, 0, 0]);
            pending.push((body, send));
            if !replacement && i < 3 {
                continue;
            }
            for (q, mut st) in pending.drain(..).rev() {
                let reply = answer(&q[2..]);
                if q[16] == b'x' {
                    st.reset(3u32.into()).unwrap();
                    continue;
                }
                st.write_all(&(reply.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                st.write_all(&reply).await.unwrap();
                st.finish().unwrap();
            }
        }
        connection.closed().await;
    }
}

async fn run(root: &Path) {
    let chain = signed_tls_certificate_chain(HOST, TestCertificateValidity::Current).unwrap();
    std::fs::write(root, chain.root_pem().unwrap()).unwrap();
    for scheme in ["quic", "h3"] {
        let h3 = scheme == "h3";
        let relay = Socks5UdpRelay::start().await;
        let config = boring_quic_server_config(
            &chain.leaf_identity,
            &[if h3 { b"h3".to_vec() } else { b"doq".to_vec() }],
            Arc::default(),
        )
        .unwrap();
        let ep = boring_quic_server_endpoint(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let remote = ep.local_addr().unwrap();
        let cfg = parse_config(&format!(
            r#"global {{ lan_interface: daerust0 }}
node {{
 n: 'socks5://{}'
}}
group {{
 proxy {{
 filter: name(n)
 policy: fixed(0)
 }}
}}
routing {{
 fallback: proxy
}}
dns {{
 upstream {{
 main: '{scheme}://{HOST}:{}'
 }}
 ecs {{
 enabled: 'true'
 default: 'manual:9.9.9.0/24'
 }}
 routing {{
 request {{
 qname(full:aa.example,full:ax.example,full:ay.example) -> route(main, ecs:'manual:8.8.8.0/24')
 qname(full:bb.example,full:bz.example) -> route(main, ecs:'manual:1.1.1.0/24')
 fallback: main
 }}
 }}
}}"#,
            relay.address(),
            remote.port()
        ));
        let (router, _, _) = dns_upstream_router_for_config(&cfg);
        let mut plan = build_resident_dns_plan(&cfg, &test_geodata())
            .unwrap()
            .with_upstream_routing(Some(Arc::new(router)));
        plan.forwarders = Arc::new(test_resident_dns_forwarder_cache());
        for action in plan
            .request_actions
            .iter_mut()
            .chain(std::iter::once(&mut plan.request_default_action))
        {
            let ResidentDnsRequestAction::Upstream(u) = action else {
                panic!("expected main")
            };
            u.target.literal_addr = Some(remote);
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut tx = Some(tx);
            for replacement in [false, true] {
                let conn = ep.accept().await.unwrap().await.unwrap();
                if let Some(tx) = tx.take() {
                    tx.send(conn.clone()).unwrap();
                }
                serve(conn, h3, replacement).await;
            }
        });
        let send = async |id: u16, label: &str, octet: u8| {
            let query = build_dns_query_packet(id, &format!("{label}.example"), 1).unwrap();
            let r = handle_resident_dns_udp_async(&plan, remote, &query).await;
            if octet == 0 {
                assert!(r.as_ref().is_err() || r.unwrap()[3] & 15 == 2);
                return;
            }
            let reply = r.unwrap();
            assert_eq!(reply[3] & 15, 0, "{scheme} {label}");
            assert_eq!(reply[..2], id.to_be_bytes());
            assert_eq!(reply[10..12], [0, 0]);
            assert!(reply.ends_with(&[192, 0, 2, octet]));
        };
        tokio::join!(
            send(301, "aa", 8),
            send(302, "bb", 1),
            send(303, "cc", 9),
            send(304, "ax", 0)
        );
        send(305, "ay", 8).await;
        assert_eq!(relay.control_connections(), 1);
        let first = rx.await.unwrap();
        first.close(0u32.into(), b"test reconnect");
        time::sleep(Duration::from_millis(70)).await;
        send(306, "bz", 1).await;
        assert!(relay.datagrams_forwarded() > 0);
        plan.shutdown_forwarders(time::Instant::now() + Duration::from_secs(2))
            .await;
        server.await.unwrap();
    }
}
