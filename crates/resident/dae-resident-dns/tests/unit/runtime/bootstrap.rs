use super::{DNS_QTYPE_A, DnsPacketView, single_answer};
use crate::runtime::routing::parse_dns_upstreams;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

async fn answer_pair(socket: &UdpSocket, last_octet: u8) {
    let mut seen = Vec::new();
    for _ in 0..2 {
        let mut buf = [0; 512];
        let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
        let view = DnsPacketView::parse(&buf[..n]).unwrap();
        let question = view.questions().next().unwrap();
        assert_eq!(
            question.qname_to_canonical_string().unwrap(),
            "dns.example."
        );
        let qtype = question.qtype();
        seen.push(qtype);
        let answer = if qtype == DNS_QTYPE_A {
            single_answer(&buf[..n], qtype, &[192, 0, 2, last_octet])
        } else {
            single_answer(&buf[..n], qtype, &[0x20; 16])
        };
        socket.send_to(&answer, peer).await.unwrap();
    }
    seen.sort();
    assert_eq!(seen, [1, 28]);
}

#[tokio::test]
async fn dns_bootstrap_is_scoped_to_the_plan_and_skips_ip_literals() {
    let global = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let explicit = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = dae_config::parse_config_sections(None, Some(
        "dns { upstream { secure: 'https://dns.example/dns-query' literal: 'tls://192.0.2.8' } }"
    ), None).unwrap();
    cfg.global.fallback_resolver = global.local_addr().unwrap().to_string();
    let mut old = None;
    for (resolver, octet) in [(&global, 1), (&explicit, 2)] {
        if octet == 2 {
            cfg.dns.bootstrap = Some(explicit.local_addr().unwrap());
        }
        let plan = parse_dns_upstreams(&cfg, Duration::from_secs(60)).unwrap();
        let mut target = plan.by_tag["secure"].target.clone();
        target.resolver_mark = 0;
        assert_eq!(target.host, "dns.example");
        assert_eq!(target.fallback_resolver, resolver.local_addr().unwrap());
        if let Some(previous) = old {
            assert_ne!(target, previous);
        }
        let (snapshot, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(target.resolve_addrs(), answer_pair(resolver, octet))
        })
        .await
        .unwrap();
        let addresses = snapshot.unwrap();
        assert_eq!(
            addresses.as_slice()[0],
            SocketAddr::from(([192, 0, 2, octet], 443))
        );
        assert_eq!(addresses, target.resolve_addrs().await.unwrap());
        let literal = plan.by_tag["literal"].target.resolve_addrs().await.unwrap();
        assert_eq!(
            literal.as_slice(),
            &[SocketAddr::from(([192, 0, 2, 8], 853))]
        );
        old = Some(target);
    }
    for socket in [global, explicit] {
        assert_eq!(
            socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

#[tokio::test]
async fn expired_addresses_refresh_via_bootstrap_and_initial_failure_never_uses_global() {
    let global = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut config = dae_config::parse_config_sections(
        None,
        Some(&format!(
            "dns {{ bootstrap: '{}' upstream {{ dot: 'tls://dns.example' }} }}",
            bootstrap.local_addr().unwrap()
        )),
        None,
    )
    .unwrap();
    config.global.fallback_resolver = global.local_addr().unwrap().to_string();
    let plan = parse_dns_upstreams(&config, Duration::ZERO).unwrap();
    let mut target = plan.by_tag["dot"].target.clone();
    target.resolver_mark = 0;
    tokio::time::timeout(Duration::from_secs(3), async {
        let fail = async {
            let mut buf = [0; 512];
            for _ in 0..2 {
                let (_, peer) = bootstrap.recv_from(&mut buf).await.unwrap();
                bootstrap.send_to(&[0], peer).await.unwrap();
            }
        };
        let (result, ()) = tokio::join!(target.resolve_addrs(), fail);
        assert!(result.is_err());
        for octet in [31, 32] {
            let (result, ()) = tokio::join!(target.resolve_addrs(), answer_pair(&bootstrap, octet));
            assert_eq!(
                result.unwrap().as_slice()[0],
                SocketAddr::from(([192, 0, 2, octet], 853))
            );
        }
    })
    .await
    .unwrap();
    assert_eq!(
        global.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
