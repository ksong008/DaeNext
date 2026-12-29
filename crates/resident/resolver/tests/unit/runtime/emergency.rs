use super::*;
use ::lifecycle::ResidentStopSignal;
use std::sync::atomic::AtomicUsize;
use tokio::net::UdpSocket;

struct NoGeo;
impl ResidentDnsGeodata for NoGeo {
    fn expand_request_qname_rules(
        &self,
        rules: &[RoutingRule],
    ) -> Result<Vec<RoutingRule>, String> {
        Ok(rules.to_vec())
    }
    fn expand_response_qname_rules(
        &self,
        rules: &[RoutingRule],
    ) -> Result<Vec<RoutingRule>, String> {
        Ok(rules.to_vec())
    }
    fn expand_response_ip_params(&self, params: &[Param]) -> Result<Vec<Param>, String> {
        Ok(params.to_vec())
    }
    fn shared_domain_set(
        &self,
        _: &str,
        _: Vec<String>,
    ) -> Result<::routing::SharedDomainSet, String> {
        Err("no sets".into())
    }
}

#[derive(Default)]
struct Server {
    failed: std::sync::atomic::AtomicBool,
    queries: AtomicUsize,
    probes: AtomicUsize,
}

async fn server(last: u8) -> (SocketAddr, Arc<Server>, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let stats = Arc::new(Server::default());
    let s = Arc::clone(&stats);
    let task = tokio::spawn(async move {
        let mut buf = [0; 1024];
        loop {
            let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
            let query = &buf[..n];
            let request = DnsPacketView::parse(query).unwrap();
            let name = request
                .questions()
                .next()
                .unwrap()
                .qname_to_canonical_string()
                .unwrap();
            let probe = matches!(name.as_str(), "example.com." | "example.org.");
            if probe {
                s.probes.fetch_add(1, Relaxed);
            } else {
                s.queries.fetch_add(1, Relaxed);
            }
            let reply = if s.failed.load(Acquire) || name.starts_with("missing") {
                let mut reply = query.to_vec();
                reply[2] |= 128;
                reply[3] = if name.starts_with("missing") { 3 } else { 2 };
                reply
            } else {
                crate::runtime::tests::a_response_for_query(query, [192, 0, 2, last])
            };
            socket.send_to(&reply, peer).await.unwrap();
        }
    });
    (addr, stats, task)
}

fn plan(a: SocketAddr, b: SocketAddr, backup: SocketAddr) -> Arc<ResidentDnsPlan> {
    let config = config::parse_config_sections(
        Some(&format!(
            "global {{ fallback_resolver: 'tcp+udp://{backup}' }}"
        )),
        Some(&format!(
            "dns {{
          cache_ttl: 600
          upstream {{ a: 'udp://{a}' b: 'udp://{b}' unused: 'udp://127.0.0.1:7' }}
          routing {{
             request {{ qtype(aaaa) -> b fallback: a }}
             response {{ ip(192.0.2.44/32) -> reject fallback: accept }}
          }}
        }}"
        )),
        None,
    )
    .unwrap();
    Arc::new(build_resident_dns_plan_with_refresh_interval(&config, &NoGeo, INTERVAL).unwrap())
}

async fn ask(plan: &ResidentDnsPlan, name: &str) -> Vec<u8> {
    let q = build_dns_query_packet(83, name, 1).unwrap();
    time::timeout(
        Duration::from_secs(2),
        handle_resident_dns_local_trace_async(plan, "127.0.0.1:53".parse().unwrap(), &q),
    )
    .await
    .unwrap()
    .unwrap()
    .response
}

async fn wait(mut ready: impl FnMut() -> bool) {
    time::timeout(Duration::from_secs(9), async {
        while !ready() {
            time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn emergency_normal_negative_partial_and_disabled_are_silent() {
    let (a, sa, ta) = server(1).await;
    let (b, sb, tb) = server(2).await;
    let (backup, s, t) = server(3).await;
    let plan = plan(a, b, backup);
    let emergency = plan.emergency.as_ref().unwrap();
    assert_eq!(emergency.primaries.len(), 2);
    let (lease, owner) = plan.resource_owner(ResidentStopSignal::shared()).unwrap();
    let owner = tokio::spawn(owner);
    assert_eq!(ask(&plan, "ok.example").await.last(), Some(&1));
    for i in 0..4 {
        assert_eq!(ask(&plan, &format!("missing{i}.example")).await[3] & 15, 3);
    }
    assert_eq!(sa.probes.load(Relaxed), 0);
    sa.failed.store(true, Release);
    for i in 0..3 {
        assert_eq!(ask(&plan, &format!("fail{i}.example")).await[3] & 15, 2);
    }
    wait(|| sb.probes.load(Relaxed) > 0 && emergency.state.load(Acquire) == 0).await;
    assert_eq!(sb.queries.load(Relaxed), 0);
    assert_eq!(s.queries.load(Relaxed) + s.probes.load(Relaxed), 0);
    drop(lease);
    owner.await.unwrap();
    for task in [ta, tb, t] {
        task.abort()
    }
}

#[tokio::test]
async fn emergency_all_down_isolated_cache_recovery_and_no_private_leak() {
    let (a, sa, ta) = server(1).await;
    let (b, sb, tb) = server(2).await;
    let (backup, s, t) = server(3).await;
    let plan = plan(a, b, backup);
    let emergency = plan.emergency.as_ref().unwrap();
    let (lease, owner) = plan.resource_owner(ResidentStopSignal::shared()).unwrap();
    let owner = tokio::spawn(owner);
    sa.failed.store(true, Release);
    sb.failed.store(true, Release);
    for i in 0..3 {
        assert_eq!(ask(&plan, &format!("fail{i}.example")).await[3] & 15, 2);
    }
    wait(|| emergency.epoch().is_some()).await;
    assert_eq!(s.queries.load(Relaxed), 0);
    assert_eq!(sa.probes.load(Relaxed), 2);
    assert_eq!(sb.probes.load(Relaxed), 2);
    for name in [
        "printer",
        "pc.local",
        "box.lan",
        "host.home.arpa",
        "x.internal",
    ] {
        assert_eq!(ask(&plan, name).await[3] & 15, 2);
    }
    assert_eq!(s.queries.load(Relaxed), 0);
    for _ in 0..2 {
        let wire = ask(&plan, "service.example").await;
        let reply = DnsPacketView::parse(&wire).unwrap();
        let answer = reply.answers().next().unwrap().unwrap();
        assert!(answer.ttl() <= 30);
        assert_eq!(wire.last(), Some(&3));
    }
    assert_eq!(s.queries.load(Relaxed), 1);
    assert_eq!(s.probes.load(Relaxed), 0);
    assert_eq!(plan.cache.snapshot_for_reload().unwrap().entry_count(), 0);
    sa.failed.store(false, Release);
    wait(|| emergency.epoch().is_none()).await;
    assert_eq!(ask(&plan, "service.example").await.last(), Some(&1));
    assert_eq!(s.queries.load(Relaxed), 1);
    drop(lease);
    owner.await.unwrap();
    for task in [ta, tb, t] {
        task.abort()
    }
}

#[tokio::test]
async fn emergency_response_still_obeys_reject() {
    let (backup, s, t) = server(44).await;
    let plan = plan(backup, backup, backup);
    let emergency = plan.emergency.as_ref().unwrap();
    assert_eq!(emergency.primaries.len(), 1);
    emergency.state.store(8, Release);
    let answer = ask(&plan, "reject.example").await;
    assert_eq!(answer[6..8], [0, 0]);
    assert_eq!(s.queries.load(Relaxed), 1);
    t.abort();
}

#[tokio::test]
async fn emergency_confirms_silent_primary_group_and_respects_legacy_or_empty() {
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let a = silent.local_addr().unwrap();
    let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let b = second.local_addr().unwrap();
    let (backup, s, t) = server(4).await;
    let dns = format!(
        "dns {{
        upstream {{ a: 'udp://{a}' b: 'tcp+udp://{b}' }}
        resolver {{ pair: 'parallel(a,b)' }}
        routing {{ request {{ fallback: pair }} }}
    }}"
    );
    let compile = |raw: &str| {
        let config = config::parse_config_sections(
            Some(&format!("global {{ fallback_resolver: '{raw}' }}")),
            Some(&dns),
            None,
        )
        .unwrap();
        build_resident_dns_plan_with_refresh_interval(&config, &NoGeo, INTERVAL).unwrap()
    };
    for raw in ["", "8.8.8.8:53"] {
        assert!(compile(raw).emergency.is_none());
    }
    let plan = compile(&format!("tcp+udp://{backup}"));
    let emergency = plan.emergency.as_ref().unwrap();
    assert_eq!(emergency.primaries.len(), 2);
    assert!(emergency.all_down(&plan).await);
    assert!(silent.try_recv_from(&mut [0; 512]).is_ok());
    assert!(second.try_recv_from(&mut [0; 512]).is_ok());
    // With UDP still silent, a working TCP listener prevents activation.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpListener::bind(b).await.unwrap();
    let respond = async {
        let (mut stream, _) = tcp.accept().await.unwrap();
        let mut q = vec![0; stream.read_u16().await.unwrap() as usize];
        stream.read_exact(&mut q).await.unwrap();
        let reply = crate::runtime::tests::a_response_for_query(&q, [192, 0, 2, 9]);
        stream.write_u16(reply.len() as u16).await.unwrap();
        stream.write_all(&reply).await.unwrap();
    };
    let (down, ()) = time::timeout(Duration::from_secs(7), async {
        tokio::join!(emergency.all_down(&plan), respond)
    })
    .await
    .unwrap();
    assert!(!down);
    assert_eq!(s.queries.load(Relaxed) + s.probes.load(Relaxed), 0);
    t.abort();
}

#[tokio::test]
async fn emergency_recovery_discards_inflight_answer() {
    let backup = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let (a, _, t) = server(5).await;
    let plan = plan(a, a, backup.local_addr().unwrap());
    let standby = plan.emergency.as_ref().unwrap();
    standby.state.store(8, Release);
    let query = build_dns_query_packet(123, "late.example", 1).unwrap();
    let late = async {
        let mut buf = [0; 1024];
        let (n, peer) = backup.recv_from(&mut buf).await.unwrap();
        standby.recovered().await;
        let reply = crate::runtime::tests::a_response_for_query(&buf[..n], [192, 0, 2, 6]);
        backup.send_to(&reply, peer).await.unwrap();
    };
    let (result, ()) = time::timeout(Duration::from_secs(2), async {
        tokio::join!(
            handle_resident_dns_local_trace_async(&plan, a, &query),
            late
        )
    })
    .await
    .unwrap();
    assert!(result.is_err());
    assert_eq!(plan.cache.entry_count().unwrap(), 0);
    assert_eq!(ask(&plan, "late.example").await.last(), Some(&5));
    t.abort();
}

#[tokio::test]
async fn emergency_recovery_serializes_commits_and_rejects_old_responses() {
    let plan = plan(
        ([127, 0, 0, 1], 19001).into(),
        ([127, 0, 0, 1], 19002).into(),
        ([127, 0, 0, 1], 19003).into(),
    );
    let emergency = plan.emergency.as_ref().unwrap();
    let epoch = PROBING + 1;
    emergency.state.store(epoch, Release);
    let commit = emergency.begin_response_commit(epoch).await.unwrap();
    let recovery = emergency.recovered();
    tokio::pin!(recovery);
    assert!(futures_util::poll!(&mut recovery).is_pending());
    assert_eq!(emergency.epoch(), Some(epoch));
    drop(commit);
    recovery.await;
    assert!(emergency.begin_response_commit(epoch).await.is_none());
    emergency.state.store(epoch + 1, Release);
    assert!(emergency.begin_response_commit(epoch).await.is_none());
    assert!(emergency.begin_response_commit(epoch + 1).await.is_some());
}

#[tokio::test]
async fn ecs_primary_can_use_emergency_but_stripped_client_subnet_cannot() {
    let (a, sa, ta) = server(1).await;
    let (backup, s, t) = server(3).await;
    let cfg=config::parse_config_sections(
        Some(&format!("global {{ fallback_resolver: 'tcp+udp://{backup}' }}")),
        Some(&format!("dns {{\n upstream {{ a: 'udp://{a}' }}\n ecs {{ enabled: 'true' client: 'strip' default: 'manual 8.8.8.0/24' }}\n routing {{ request {{ fallback: a }} }}\n}}")),
        None).unwrap();
    let plan = build_resident_dns_plan_with_refresh_interval(&cfg, &NoGeo, INTERVAL).unwrap();
    let emergency = plan.emergency.as_ref().unwrap();
    emergency.state.store(PROBING + 1, Release);
    assert_eq!(ask(&plan, "normal.example").await.last(), Some(&3));
    assert_eq!(s.queries.load(Relaxed), 1);
    let q = build_dns_query_packet(77, "client.example", 1).unwrap();
    let q = crate::edns::ecs_query(
        &DnsPacketView::parse(&q).unwrap(),
        &IpPrefix::new("1.1.1.0".parse().unwrap(), 24).unwrap(),
    )
    .unwrap();
    let reply = handle_resident_dns_udp_async(&plan, a, &q).await.unwrap();
    assert!(reply.windows(4).any(|w| w == [192, 0, 2, 1]));
    assert_eq!(sa.queries.load(Relaxed), 1);
    assert_eq!(s.queries.load(Relaxed), 1);
    ta.abort();
    t.abort();
}
