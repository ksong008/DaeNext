use super::*;

#[tokio::test]
async fn tcp_udp_fast_udp_response_does_not_admit_a_tcp_request() {
    let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(target).await.unwrap();
    let udp_server = tokio::spawn(async move {
        let mut request = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let (read, peer) = udp.recv_from(&mut request).await.unwrap();
        let response = dns_pressure_response_for_query(
            &request[..read],
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 43)),
            60,
        );
        udp.send_to(&response, peer).await.unwrap();
    });
    let tcp_server = tokio::spawn(async move {
        time::timeout(Duration::from_millis(150), tcp.accept())
            .await
            .is_ok()
    });
    let upstream = parse_dns_upstream(
        1,
        "udp-lead",
        &format!("tcp+udp://{target}"),
        test_fallback_resolver(),
        0,
    )
    .unwrap();

    let response = transport::forward_dns_to_upstream_async(
        &upstream,
        QUERY,
        &ResidentDnsPlan::asis(0),
        &Arc::new(test_resident_dns_forwarder_cache()),
        ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT),
    )
    .await
    .unwrap();

    assert_eq!(&response[0..2], &QUERY[0..2]);
    udp_server.await.unwrap();
    assert!(!tcp_server.await.unwrap(), "fast UDP admitted TCP work");
}

#[tokio::test]
async fn tcp_udp_preserves_the_complete_udp_target_set_during_the_udp_lead() {
    let live = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let live_target = live.local_addr().unwrap();
    let unavailable_target =
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), live_target.port());
    let server = tokio::spawn(async move {
        let mut request = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let (read, peer) = live.recv_from(&mut request).await.unwrap();
        let response = dns_pressure_response_for_query(
            &request[..read],
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 44)),
            60,
        );
        live.send_to(&response, peer).await.unwrap();
    });
    let upstream = ResidentDnsUpstream {
        index: 1,
        tag: "multi-address".to_owned(),
        target: ResidentDnsUpstreamTarget {
            authority: Arc::from(format!("resolver.fixture.invalid:{}", live_target.port())),
            host: "resolver.fixture.invalid".to_owned(),
            port: live_target.port(),
            literal_addr: None,
            fallback_resolver: test_fallback_resolver(),
            resolver_mark: 0,
            resolved_addrs: Arc::default(),
        },
        scheme: ResidentDnsUpstreamScheme::TcpUdp,
        path: Arc::from(""),
    };
    upstream
        .target
        .resolved_addrs
        .seed(
            vec![unavailable_target, live_target],
            Duration::from_secs(60),
        )
        .await;

    let response = transport::forward_dns_to_upstream_async(
        &upstream,
        QUERY,
        &ResidentDnsPlan::asis(0),
        &Arc::new(test_resident_dns_forwarder_cache()),
        ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT),
    )
    .await
    .unwrap();
    server.await.unwrap();
    assert_eq!(&response[0..2], &QUERY[0..2]);
}

#[tokio::test]
async fn tcp_udp_tcp_response_does_not_wait_for_blackholed_udp() {
    // TCP's ephemeral allocator does not reserve the corresponding UDP port.
    let mut pair = None;
    for _ in 0..32 {
        let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        match tokio::net::UdpSocket::bind(tcp.local_addr().unwrap()).await {
            Ok(udp) => {
                pair = Some((tcp, udp));
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => panic!("bind UDP blackhole: {error}"),
        }
    }
    let (tcp, _udp_blackhole) = pair.expect("no shared TCP/UDP loopback port after 32 attempts");
    let target = tcp.local_addr().unwrap();
    let tcp_server = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let request_len = stream.read_u16().await.unwrap() as usize;
        let mut request = vec![0_u8; request_len];
        stream.read_exact(&mut request).await.unwrap();
        let response =
            dns_pressure_response_for_query(&request, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 47)), 60);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });
    let upstream = parse_dns_upstream(
        1,
        "parallel",
        &format!("tcp+udp://{target}"),
        test_fallback_resolver(),
        0,
    )
    .unwrap();
    let started = time::Instant::now();

    let response = transport::forward_dns_to_upstream_async(
        &upstream,
        QUERY,
        &ResidentDnsPlan::asis(0),
        &Arc::new(test_resident_dns_forwarder_cache()),
        ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT),
    )
    .await
    .unwrap();

    assert_eq!(&response[0..2], &QUERY[0..2]);
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "TCP started without the UDP hedge lead: {:?}",
        started.elapsed()
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "TCP response waited for the blackholed UDP branch: {:?}",
        started.elapsed()
    );
    tcp_server.await.unwrap();
}

#[tokio::test]
async fn tcp_udp_uses_fresh_tcp_phase_after_truncated_udp_response() {
    let tcp = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let target = tcp.local_addr().unwrap();
    let udp = tokio::net::UdpSocket::bind(target).await.unwrap();
    let (tcp_request_started, mut wait_for_tcp_request) = tokio::sync::oneshot::channel();
    let (udp_truncated_sent, wait_for_udp_truncated) = tokio::sync::oneshot::channel();
    let udp_server = tokio::spawn(async move {
        let mut request = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        let (read, peer) = udp.recv_from(&mut request).await.unwrap();
        let tcp_started_before_truncated =
            time::timeout(Duration::from_millis(20), &mut wait_for_tcp_request)
                .await
                .is_ok();
        let mut response = dns_pressure_response_for_query(
            &request[..read],
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 45)),
            60,
        );
        response[2] |= 0x02;
        udp.send_to(&response, peer).await.unwrap();
        let _ = udp_truncated_sent.send(());
        tcp_started_before_truncated
    });
    let tcp_server = tokio::spawn(async move {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let request_len = stream.read_u16().await.unwrap() as usize;
        let mut request = vec![0_u8; request_len];
        stream.read_exact(&mut request).await.unwrap();
        let _ = tcp_request_started.send(());
        wait_for_udp_truncated.await.unwrap();
        let response =
            dns_pressure_response_for_query(&request, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 46)), 60);
        stream.write_u16(response.len() as u16).await.unwrap();
        stream.write_all(&response).await.unwrap();
    });
    let upstream = parse_dns_upstream(
        1,
        "mixed",
        &format!("tcp+udp://{target}"),
        test_fallback_resolver(),
        0,
    )
    .unwrap();

    let response = time::timeout(
        Duration::from_secs(2),
        transport::forward_dns_to_upstream_async(
            &upstream,
            QUERY,
            &ResidentDnsPlan::asis(0),
            &Arc::new(test_resident_dns_forwarder_cache()),
            ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT),
        ),
    )
    .await
    .expect("parallel TCP and UDP branches did not finish after the truncated UDP response")
    .unwrap();
    let tcp_started_before_truncated = time::timeout(Duration::from_secs(2), async {
        let tcp_started_before_truncated = udp_server.await.unwrap();
        tcp_server.await.unwrap();
        tcp_started_before_truncated
    })
    .await
    .expect("tcp+udp fixture servers did not finish");
    assert!(
        !tcp_started_before_truncated,
        "TCP was admitted before the UDP truncated response"
    );
    assert_eq!(&response[0..2], &QUERY[0..2]);
    assert_eq!(response[2] & 0x02, 0);
}
