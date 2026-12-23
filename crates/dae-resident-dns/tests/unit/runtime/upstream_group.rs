use super::*;
use std::time::Duration;
use tokio::net::UdpSocket;

fn group(mode: &str, tags: &str, addresses: &[SocketAddr; 3]) -> ResidentDnsRequestAction {
    let text = format!(
        "global {{}}\nrouting {{}}\ndns {{\nupstream {{\none: 'udp://{}'\ntwo: 'udp://{}'\nthree: 'udp://{}'\n}}\nrouting {{\nrequest {{\nfallback: {mode}({tags})\n}}\n}}\n}}",
        addresses[0], addresses[1], addresses[2]
    );
    let sections = dae_config::parser::parse_config(&text).unwrap();
    let config = dae_config::schema::build_config(&sections).unwrap();
    let upstreams = parse_dns_upstreams(&config, Duration::from_secs(30)).unwrap();
    parse_request_default_action(&config.dns.routing.request.fallback, &upstreams.by_tag).unwrap()
}

async fn respond(socket: &UdpSocket, rcode: u8) {
    let mut buf = [0; 512];
    let (n, client) = socket.recv_from(&mut buf).await.unwrap();
    let packet = if rcode == 0 {
        tests::a_response_for_query(&buf[..n], [192, 0, 2, 3])
    } else {
        buf[2] = 0x81;
        buf[3] = 0x80 | rcode;
        buf[..n].to_vec()
    };
    socket.send_to(&packet, client).await.unwrap();
}

#[tokio::test]
async fn parallel_skips_errors_and_shares_only_the_third_upstreams_accepted_answer() {
    let mut servers = Vec::new();
    for _ in 0..3 {
        servers.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    }
    let addresses = std::array::from_fn(|i| servers[i].local_addr().unwrap());
    let mut plan = ResidentDnsPlan::asis(0);
    plan.request_default_action = group("parallel", "one,two,three", &addresses);
    let wire = build_dns_query_packet(0x1234, "www.example", 1).unwrap();
    let request = DnsPacketView::parse(&wire).unwrap();
    let key = |action: &ResidentDnsRequestAction| {
        response_cache::scoped_key(
            dns_cache_key_for_request(&request).unwrap(),
            &request,
            action,
            addresses[0],
        )
    };
    let original = key(&plan.request_default_action);
    assert_ne!(
        original,
        key(&group("parallel", "three,two,one", &addresses))
    );
    assert_ne!(
        original,
        key(&group("staggered", "one,two,three", &addresses))
    );

    let result = time::timeout(Duration::from_secs(3), async {
        let (result, (), (), ()) = tokio::join!(
            handle_resident_dns_local_trace_async(&plan, addresses[0], &wire),
            respond(&servers[0], 2),
            respond(&servers[1], 5),
            respond(&servers[2], 0)
        );
        result.unwrap()
    })
    .await
    .unwrap();
    assert_eq!(result.trace.request_routing, "parallel");
    assert_eq!(result.trace.upstream.as_deref(), Some("three"));
    assert!(result.response.ends_with(&[192, 0, 2, 3]));
    let response = handle_resident_dns_udp_async(&plan, addresses[0], &wire)
        .await
        .unwrap();
    assert!(response.ends_with(&[192, 0, 2, 3]));
    assert_eq!(plan.cache.entry_count().unwrap(), 1);
    let metrics = plan.cache.cache_metrics();
    assert_eq!(metrics["secondaryWins"], 1);
    assert_eq!(metrics["upstreamExchanges"], 3);
}

#[tokio::test]
async fn staggered_does_not_send_a_backup_after_a_fast_nxdomain() {
    let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut plan = ResidentDnsPlan::asis(0);
    let addresses = [
        first.local_addr().unwrap(),
        "127.0.0.1:1".parse().unwrap(),
        "127.0.0.1:2".parse().unwrap(),
    ];
    plan.request_default_action = group("staggered", "one,two,three", &addresses);
    let query = build_dns_query_packet(7, "negative.example", 1).unwrap();
    let (answer, ()) = tokio::join!(
        handle_resident_dns_udp_async(&plan, addresses[0], &query),
        respond(&first, 3)
    );
    assert_eq!(answer.unwrap()[3] & 15, 3);
    assert_eq!(plan.cache.cache_metrics()["secondaryStarted"], 0);
}
