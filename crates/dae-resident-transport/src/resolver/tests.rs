use super::*;
use dae_dns::DnsPacketView;
use tokio::net::UdpSocket;

const TEST_SYSTEM_RESOLVABLE_HOST: &str = "localhost";
const TEST_UPSTREAM_PORT: u16 = 5353;
const TEST_UNREACHABLE_FALLBACK_RESOLVER: &str = "127.0.0.1:9";

#[test]
fn socket_addr_selection_preserves_resolver_order() {
    let ipv4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 443);
    let ipv6 = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10)),
        443,
    );

    assert_eq!(select_first_socket_addr([ipv4, ipv6]), Some(ipv4));
    assert_eq!(select_first_socket_addr([ipv6, ipv4]), Some(ipv6));
    assert_eq!(select_first_socket_addr([ipv4]), Some(ipv4));
}

#[test]
fn dns_transaction_ids_are_not_constant() {
    let mut seen = std::collections::HashSet::new();
    for _ in 0..64 {
        let id = dns_transaction_id();
        seen.insert(id);
    }
    // All 64 IDs being equal has probability 2^-1008; a constant txid would
    // defeat the spoofing protection this function exists to provide.
    assert!(
        seen.len() >= 2,
        "transaction IDs must vary across calls, got {seen:?}"
    );
}

#[test]
fn fallback_ttl_is_bounded_by_answers_and_configured_refresh() {
    assert_eq!(
        resolved_host_valid_for(Some(15), Duration::from_secs(60)),
        Duration::from_secs(15)
    );
    assert_eq!(
        resolved_host_valid_for(Some(120), Duration::from_secs(30)),
        Duration::from_secs(30)
    );
    assert_eq!(
        resolved_host_valid_for(Some(0), Duration::from_secs(30)),
        Duration::ZERO
    );
    assert_eq!(
        resolved_host_valid_for(None, Duration::from_secs(45)),
        Duration::from_secs(45)
    );
}

#[tokio::test]
async fn literal_target_uses_configured_refresh_interval() {
    let refresh_interval = Duration::from_secs(45);
    let resolved = resolve_host_addrs_with_configured_fallback_dns_ttl(
        "192.0.2.20",
        53,
        TEST_UNREACHABLE_FALLBACK_RESOLVER.parse().unwrap(),
        0,
        "resolve literal test upstream",
        refresh_interval,
    )
    .await
    .unwrap();

    assert_eq!(resolved.valid_for, refresh_interval);
    assert_eq!(resolved.addrs, vec!["192.0.2.20:53".parse().unwrap()]);
}

#[tokio::test]
async fn system_dns_success_does_not_require_fallback_resolver() {
    let resolved = resolve_host_with_configured_fallback_dns(
        TEST_SYSTEM_RESOLVABLE_HOST,
        TEST_UPSTREAM_PORT,
        TEST_UNREACHABLE_FALLBACK_RESOLVER.parse().unwrap(),
        0,
        "resolve test upstream",
    )
    .await
    .unwrap();

    assert_eq!(resolved.port(), TEST_UPSTREAM_PORT);
    assert!(resolved.ip().is_loopback(), "{resolved}");
}

#[tokio::test]
async fn fallback_dns_resolves_a_before_aaaa_record() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let resolver = socket.local_addr().unwrap();
    let expected = Ipv4Addr::new(192, 0, 2, 10);
    let server = tokio::spawn(async move {
        let mut buf = [0_u8; 512];
        let (read, peer) = socket.recv_from(&mut buf).await.unwrap();
        let query = &buf[..read];
        let view = DnsPacketView::parse(query).unwrap();
        let question = view.questions().next().unwrap();
        assert_eq!(
            question.qname_to_canonical_string().unwrap(),
            "fallback.example."
        );
        assert_eq!(question.qtype(), DNS_QTYPE_A);
        let mut response = Vec::new();
        response.extend_from_slice(&query[0..2]);
        response.extend_from_slice(&0x8180_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..view.answer_offset()]);
        response.extend_from_slice(&0xc00c_u16.to_be_bytes());
        response.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
        response.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
        response.extend_from_slice(&60_u32.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&expected.octets());
        socket.send_to(&response, peer).await.unwrap();
    });

    let resolved =
        resolve_host_with_fallback_dns("fallback.example", 443, resolver, 0, "resolve test")
            .await
            .unwrap();

    assert_eq!(resolved, SocketAddr::new(IpAddr::V4(expected), 443));
    server.await.unwrap();
}

#[tokio::test]
async fn fallback_dns_resolves_a_record_without_system_resolver() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let resolver = socket.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let mut buf = [0_u8; 512];
        let (read, peer) = socket.recv_from(&mut buf).await.unwrap();
        let query = &buf[..read];
        let view = DnsPacketView::parse(query).unwrap();
        let question = view.questions().next().unwrap();
        assert_eq!(
            question.qname_to_canonical_string().unwrap(),
            "fallback.example."
        );
        assert_eq!(question.qtype(), DNS_QTYPE_A);
        let mut response = Vec::new();
        response.extend_from_slice(&query[0..2]);
        response.extend_from_slice(&0x8180_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&1_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&0_u16.to_be_bytes());
        response.extend_from_slice(&query[12..view.answer_offset()]);
        response.extend_from_slice(&0xc00c_u16.to_be_bytes());
        response.extend_from_slice(&DNS_QTYPE_A.to_be_bytes());
        response.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
        response.extend_from_slice(&60_u32.to_be_bytes());
        response.extend_from_slice(&4_u16.to_be_bytes());
        response.extend_from_slice(&[192, 0, 2, 10]);
        socket.send_to(&response, peer).await.unwrap();
    });

    let resolved =
        resolve_host_qtype_with_fallback_dns("fallback.example", resolver, 0, DNS_QTYPE_A)
            .await
            .unwrap();

    assert_eq!(resolved.ips, vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))]);
    assert_eq!(resolved.min_ttl, Some(60));
    server.await.unwrap();
}

#[tokio::test]
async fn bootstrap_dns_address_list_keeps_a_before_aaaa() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let resolver = socket.local_addr().unwrap();
    let expected_v4 = Ipv4Addr::new(192, 0, 2, 10);
    let expected_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 10);
    let server = tokio::spawn(async move {
        let mut seen = Vec::new();
        let mut buf = [0_u8; 512];
        for _ in 0..2 {
            let (read, peer) = socket.recv_from(&mut buf).await.unwrap();
            let query = &buf[..read];
            let view = DnsPacketView::parse(query).unwrap();
            let question = view.questions().next().unwrap();
            assert_eq!(
                question.qname_to_canonical_string().unwrap(),
                "fallback.example."
            );
            let qtype = question.qtype();
            seen.push(qtype);
            let mut response = Vec::new();
            response.extend_from_slice(&query[0..2]);
            response.extend_from_slice(&0x8180_u16.to_be_bytes());
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&1_u16.to_be_bytes());
            response.extend_from_slice(&0_u16.to_be_bytes());
            response.extend_from_slice(&0_u16.to_be_bytes());
            response.extend_from_slice(&query[12..view.answer_offset()]);
            response.extend_from_slice(&0xc00c_u16.to_be_bytes());
            response.extend_from_slice(&qtype.to_be_bytes());
            response.extend_from_slice(&DNS_QCLASS_IN.to_be_bytes());
            response.extend_from_slice(&60_u32.to_be_bytes());
            match qtype {
                DNS_QTYPE_A => {
                    response.extend_from_slice(&4_u16.to_be_bytes());
                    response.extend_from_slice(&expected_v4.octets());
                }
                DNS_QTYPE_AAAA => {
                    response.extend_from_slice(&16_u16.to_be_bytes());
                    response.extend_from_slice(&expected_v6.octets());
                }
                _ => panic!("unexpected qtype {qtype}"),
            }
            socket.send_to(&response, peer).await.unwrap();
        }
        seen
    });

    let resolved = resolve_host_addrs_with_bootstrap_dns_ttl(
        "fallback.example",
        443,
        resolver,
        0,
        "resolve test",
        Duration::from_secs(60),
    )
    .await
    .unwrap();

    assert_eq!(
        resolved.addrs.as_slice(),
        &[
            SocketAddr::new(IpAddr::V4(expected_v4), 443),
            SocketAddr::new(IpAddr::V6(expected_v6), 443),
        ]
    );
    assert_eq!(resolved.valid_for, Duration::from_secs(60));
    let seen = server.await.unwrap();
    assert!(seen.contains(&DNS_QTYPE_A));
    assert!(seen.contains(&DNS_QTYPE_AAAA));
}
