use super::*;
use ::lifecycle::RESIDENT_IDLE_SLEEP;

const H2_DOH_TEST_AUTHORITY: &str = "doh-fixture.invalid";
const H2_DOH_TEST_PATH: &str = "/dns-query";

#[tokio::test]
async fn doh_h2_forwarder_handles_concurrent_streams() {
    let (client_io, server_io) = tokio::io::duplex(DNS_DOH_RESPONSE_READ_LIMIT);
    let (sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let client_driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let first_query = build_dns_query_packet(0x1111, "first.example", DNS_QTYPE_A).unwrap();
    let second_query = build_dns_query_packet(0x2222, "second.example", DNS_QTYPE_A).unwrap();
    let server_first = first_query.clone();
    let server_second = second_query.clone();
    let server = tokio::spawn(async move {
        let mut server = h2::server::handshake(server_io).await.unwrap();
        let first = server.accept().await.unwrap().unwrap();
        let second = server.accept().await.unwrap().unwrap();
        send_h2_doh_response(second.1, &server_second, [192, 0, 2, 2]);
        send_h2_doh_response(first.1, &server_first, [192, 0, 2, 1]);
        let _ = time::timeout(RESIDENT_IDLE_SLEEP, server.accept()).await;
    });
    let upstream = h2_test_upstream();
    let mut first_sender = sender.clone();
    let mut second_sender = sender;
    let context = ProxyDnsRequestContext::from_timeout(std::time::Duration::from_secs(1));
    let (first, second) = tokio::join!(
        forward_dns_https_over_h2_async(&upstream, &first_query, &mut first_sender, context,),
        forward_dns_https_over_h2_async(&upstream, &second_query, &mut second_sender, context,),
    );

    assert_eq!(&first.unwrap()[0..2], &0x1111_u16.to_be_bytes());
    assert_eq!(&second.unwrap()[0..2], &0x2222_u16.to_be_bytes());
    server.await.unwrap();
    client_driver.abort();
}

#[tokio::test]
async fn doh_h2_rejects_oversized_content_length_before_waiting_for_data() {
    let (client_io, server_io) = tokio::io::duplex(8192);
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let server = tokio::spawn(async move {
        let mut connection = h2::server::handshake(server_io).await.unwrap();
        let (_, mut respond) = connection.accept().await.unwrap().unwrap();
        let headers = http::Response::builder()
            .header(http::header::CONTENT_TYPE, DOH_MEDIA_TYPE)
            .header(http::header::CONTENT_LENGTH, "65536")
            .body(())
            .unwrap();
        let _body = respond.send_response(headers, false).unwrap();
        // Keep the stream open without DATA. The client must reject headers.
        let _ = connection.accept().await;
    });
    let query = build_dns_query_packet(7, "limit.example", 1).unwrap();
    let result = forward_dns_https_over_h2_async(
        &h2_test_upstream(),
        &query,
        &mut sender,
        ProxyDnsRequestContext::from_timeout(std::time::Duration::from_secs(2)),
    )
    .await;
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("Content-Length exceeds read limit")
    );
    server.abort();
    driver.abort();
}

#[tokio::test]
async fn doh_h2_bounds_decoded_body_across_data_frames() {
    for length in [65535, 65536] {
        let (client_io, server_io) = tokio::io::duplex(128 * 1024);
        let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let query = build_dns_query_packet(7, "limit.example", 1).unwrap();
        let mut body = dns_a_response_for_query(&dns_data_with_zero_id(&query), [192, 0, 2, 1]);
        body[11] = 1;
        let rdata_len = length - body.len() - 11;
        body.extend([0, 0, 16, 0, 1, 0, 0, 0, 1]);
        body.extend((rdata_len as u16).to_be_bytes());
        body.resize(length, 0);
        let server = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server_io).await.unwrap();
            let (_, mut respond) = connection.accept().await.unwrap().unwrap();
            let headers = http::Response::builder()
                .status(200)
                .header(http::header::CONTENT_TYPE, DOH_MEDIA_TYPE)
                .body(())
                .unwrap();
            respond
                .send_response(headers, false)
                .unwrap()
                .send_data(Bytes::from(body), true)
                .unwrap();
            let _ = time::timeout(std::time::Duration::from_millis(100), connection.accept()).await;
        });
        let result = forward_dns_https_over_h2_async(
            &h2_test_upstream(),
            &query,
            &mut sender,
            ProxyDnsRequestContext::from_timeout(std::time::Duration::from_secs(2)),
        )
        .await;
        if length == 65535 {
            assert_eq!(result.unwrap().len(), length);
        } else {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("exceeds read limit"), "{error}");
        }
        server.await.unwrap();
        driver.abort();
    }
}

pub(super) fn send_h2_doh_response(
    mut respond: h2::server::SendResponse<Bytes>,
    query: &[u8],
    address: [u8; 4],
) {
    let response = http::Response::builder()
        .status(http::StatusCode::OK)
        .header(http::header::CONTENT_TYPE, DOH_MEDIA_TYPE)
        .body(())
        .unwrap();
    let mut stream = respond.send_response(response, false).unwrap();
    let response = dns_a_response_for_query(&dns_data_with_zero_id(query), address);
    stream.send_data(Bytes::from(response), true).unwrap();
}

pub(crate) fn h2_test_upstream() -> ResidentDnsUpstream {
    ResidentDnsUpstream {
        index: 0,
        tag: "h2-fixture".to_owned(),
        target: ResidentDnsUpstreamTarget {
            authority: Arc::from(H2_DOH_TEST_AUTHORITY),
            host: H2_DOH_TEST_AUTHORITY.to_owned(),
            port: DNS_HTTPS_DEFAULT_PORT,
            literal_addr: None,
            fallback_resolver: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DNS_DEFAULT_PORT),
            resolver_mark: 0,
            resolved_addrs: Arc::default(),
        },
        scheme: ResidentDnsUpstreamScheme::Https,
        path: Arc::from(H2_DOH_TEST_PATH),
    }
}

fn dns_a_response_for_query(query: &[u8], address: [u8; 4]) -> Vec<u8> {
    let view = DnsPacketView::parse(query).unwrap();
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
    response.extend_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&60_u32.to_be_bytes());
    response.extend_from_slice(&4_u16.to_be_bytes());
    response.extend_from_slice(&address);
    response
}

#[tokio::test]
async fn one_h2_connection_carries_two_ecs_rule_prefixes_in_reverse_reply_order() {
    use std::time::Duration;
    let text = r#"
global {}
routing {}
dns {
 upstream {
  h2-fixture: 'https://8.8.8.8/dns-query'
 }
 ecs {
  enabled: 'true'
 }
 routing {
  request {
   qname(full:first.example) -> route(h2-fixture, ecs:'manual:1.1.1.0/24')
   fallback: route(h2-fixture, ecs:'manual:8.8.4.0/24')
  }
 }
}
"#;
    let cfg = config::schema::build_config(&config::parser::parse_config(text).unwrap()).unwrap();
    let mut plan = ResidentDnsPlan::asis(0);
    plan.ecs = ecs::Policy::compile(&cfg).unwrap();
    let mut upstream = h2_test_upstream();
    let addr = "127.0.0.1:443".parse().unwrap();
    upstream.target.literal_addr = Some(addr);
    let action = ResidentDnsRequestAction::Upstream(upstream.clone());
    let target = ResidentDnsUpstreamRoutedTarget {
        target: addr,
        selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
    };
    let build = |rule, name| {
        let wire = build_dns_query_packet(0x1111 + rule as u16, name, DNS_QTYPE_A).unwrap();
        let request = DnsPacketView::parse(&wire).unwrap();
        let mut key = response_cache::scoped_key(
            dns_cache_key_for_request(&request).unwrap(),
            &request,
            &action,
            addr,
        );
        let session = plan
            .ecs
            .as_ref()
            .unwrap()
            .prepare(&plan, &action, Instant::now(), &mut key, None, rule)
            .unwrap();
        (wire, session)
    };
    let (a, sa) = build(0, "first.example");
    let (b, sb) = build(1, "second.example");
    let (client_io, server_io) = tokio::io::duplex(DNS_DOH_RESPONSE_READ_LIMIT);
    let (mut sender, connection) = h2::client::handshake(client_io).await.unwrap();
    let driver = tokio::spawn(connection);
    let mut other = sender.clone();
    let ctx = ProxyDnsRequestContext::from_timeout(Duration::from_secs(2));
    let send = async |wire: &[u8], sender: &mut h2::client::SendRequest<Bytes>, prefix: [u8; 3]| {
        let attempt = ecs::outgoing(&upstream, &target, wire).unwrap();
        assert_eq!(attempt.payload().len() % 128, 0);
        assert!(attempt.payload().windows(3).any(|p| p == prefix));
        let result = forward_dns_https_over_h2_async(&upstream, attempt.payload(), sender, ctx)
            .await
            .unwrap();
        attempt.finish(Ok(result)).unwrap()
    };
    let server = async {
        let mut server = h2::server::handshake(server_io).await.unwrap();
        let (one, first) = server.accept().await.unwrap().unwrap();
        let (two, second) = server.accept().await.unwrap().unwrap();
        assert_eq!(one.uri().authority(), two.uri().authority());
        // Validate the two request payloads at the receiving end, independent
        // of whether the transport picked HTTP GET or POST.
        for (mut req, wire, prefix) in [(one, &a, [1, 1, 1]), (two, &b, [8, 8, 4])] {
            let subnet =
                IpPrefix::new(IpAddr::from([prefix[0], prefix[1], prefix[2], 0]), 24).unwrap();
            let payload =
                crate::edns::ecs_query(&DnsPacketView::parse(wire).unwrap(), &subnet).unwrap();
            let payload = crate::edns::pad_query(&payload).unwrap().unwrap();
            let expected = build_doh_request(
                H2_DOH_TEST_AUTHORITY,
                H2_DOH_TEST_AUTHORITY,
                H2_DOH_TEST_PATH,
                &payload,
            )
            .unwrap();
            if let Some(q) = expected.dns_query {
                assert_eq!(req.uri().query().unwrap(), format!("dns={q}"));
            } else {
                assert_eq!(
                    req.body_mut().data().await.unwrap().unwrap().as_ref(),
                    expected.body
                );
            }
        }
        send_h2_doh_response(second, &b, [192, 0, 2, 2]);
        send_h2_doh_response(first, &a, [192, 0, 2, 1]);
        let _ = time::timeout(RESIDENT_IDLE_SLEEP, server.accept()).await;
    };
    let (ra, rb, ()) = time::timeout(Duration::from_secs(3), async {
        tokio::join!(
            ecs::ACTIVE.scope(sa, send(&a, &mut sender, [1, 1, 1])),
            ecs::ACTIVE.scope(sb, send(&b, &mut other, [8, 8, 4])),
            server
        )
    })
    .await
    .unwrap();
    assert_eq!(&ra[..2], &a[..2]);
    assert_eq!(&rb[..2], &b[..2]);
    driver.abort();
}
