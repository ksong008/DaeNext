use super::*;

#[tokio::test]
#[ignore = "explicit parameterized DNS pressure test"]
async fn resident_dns_pressure_uses_parameterized_mock_upstream() {
    let Some(config) = dns_pressure_config_from_env() else {
        println!(
            "dns_pressure_result {}",
            serde_json::json!({
                "status": "skipped",
                "reason": format!("{DNS_PRESSURE_ENABLE_ENV} is not enabled"),
            })
        );
        return;
    };

    let upstream = tokio::net::UdpSocket::bind((config.bind_ip, 0))
        .await
        .unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let upstream_authority = upstream_addr.to_string();
    let received = Arc::new(AtomicUsize::new(0));
    let server_received = Arc::clone(&received);
    let response_ip = config.response_ip;
    let response_ttl = config.response_ttl;
    let upstream_expected = config.key_space.min(config.total);
    let server = tokio::spawn(async move {
        let mut buf = vec![0_u8; DNS_RESPONSE_READ_LIMIT];
        while server_received.load(Ordering::Relaxed) < upstream_expected {
            let Ok((read, peer)) = upstream.recv_from(&mut buf).await else {
                break;
            };
            server_received.fetch_add(1, Ordering::Relaxed);
            let response = dns_pressure_response_for_query(&buf[..read], response_ip, response_ttl);
            let _ = upstream.send_to(&response, peer).await;
        }
    });

    let input = r#"
        global {}
        routing {}
        dns {
          upstream {
            __UPSTREAM_TAG__: '__UPSTREAM_SCHEME__://__UPSTREAM_AUTHORITY__'
          }
          routing {
            request {
              fallback: __UPSTREAM_TAG__
            }
          }
        }
        "#
    .replace("__UPSTREAM_TAG__", &config.upstream_tag)
    .replace("__UPSTREAM_SCHEME__", &config.upstream_scheme)
    .replace("__UPSTREAM_AUTHORITY__", &upstream_authority);
    let mut plan = build_resident_dns_plan(&parse_config(&input), &test_geodata()).unwrap();
    if let Some(direct_shards) = config.direct_shards {
        Arc::get_mut(&mut plan.forwarders)
            .expect("DNS pressure plan must exclusively own its forwarder cache")
            .udp_runtime
            .direct_shards = direct_shards;
    }
    let plan = Arc::new(plan);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(config.concurrency));
    let latencies = Arc::new(Mutex::new(Vec::with_capacity(config.total)));
    let failures = Arc::new(Mutex::new(Vec::<String>::new()));
    let trace_qname = dns_pressure_qname(&config.qname_prefix, 0, &config.qname_suffix);
    let trace_query = build_dns_query_packet(1, &trace_qname, config.qtype).unwrap();
    let trace_request = DnsPacketView::parse(&trace_query).unwrap();
    let started = std::time::Instant::now();
    let trace_started = std::time::Instant::now();
    let trace =
        match handle_resident_dns_local_trace_async(&plan, upstream_addr, &trace_query).await {
            Ok(result) => {
                if let Err(err) =
                    validate_dns_response_for_request(&trace_request, &result.response, true)
                {
                    failures
                        .lock()
                        .unwrap()
                        .push(format!("{trace_qname}: {err}"));
                } else {
                    latencies
                        .lock()
                        .unwrap()
                        .push(trace_started.elapsed().as_micros());
                }
                dns_pressure_trace_json(&result.trace)
            }
            Err(err) => {
                failures
                    .lock()
                    .unwrap()
                    .push(format!("{trace_qname}: {err}"));
                serde_json::json!({"status": "fail", "error": err})
            }
        };
    let mut tasks = Vec::with_capacity(config.total);

    for index in 1..config.total {
        let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let plan = Arc::clone(&plan);
        let latencies = Arc::clone(&latencies);
        let failures = Arc::clone(&failures);
        let qname = dns_pressure_qname(
            &config.qname_prefix,
            index % config.key_space,
            &config.qname_suffix,
        );
        let qtype = config.qtype;
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let query =
                build_dns_query_packet((index as u16).wrapping_add(1), &qname, qtype).unwrap();
            let request = DnsPacketView::parse(&query).unwrap();
            let query_started = std::time::Instant::now();
            match handle_resident_dns_udp_async(&plan, upstream_addr, &query).await {
                Ok(response) => {
                    if let Err(err) = validate_dns_response_for_request(&request, &response, true) {
                        let mut failures = failures.lock().unwrap();
                        failures.push(format!("{qname}: {err}"));
                    } else {
                        let mut latencies = latencies.lock().unwrap();
                        latencies.push(query_started.elapsed().as_micros());
                    }
                }
                Err(err) => {
                    let mut failures = failures.lock().unwrap();
                    failures.push(format!("{qname}: {err}"));
                }
            }
        }));
    }

    for task in tasks {
        task.await.unwrap();
    }
    let elapsed = started.elapsed();
    if received.load(Ordering::Relaxed) < upstream_expected {
        server.abort();
        let _ = server.await;
    } else {
        server.await.unwrap();
    }

    let mut latency_values = latencies.lock().unwrap().clone();
    latency_values.sort_unstable();
    let success = latency_values.len();
    let failure_values = failures.lock().unwrap().clone();
    let failure = failure_values.len();
    let percentile = |percent: usize| -> u128 {
        if latency_values.is_empty() {
            return 0;
        }
        let rank = latency_values
            .len()
            .saturating_sub(1)
            .saturating_mul(percent)
            / 100;
        latency_values[rank]
    };
    let forwarder_metrics = plan.forwarders.metrics.snapshot();
    println!(
        "dns_pressure_result {}",
        serde_json::json!({
            "status": if failure == 0 && success == config.total { "pass" } else { "fail" },
            "total": config.total,
            "concurrency": config.concurrency,
            "success": success,
            "failure": failure,
            "upstream_received": received.load(Ordering::Relaxed),
            "upstream_expected": upstream_expected,
            "key_space": config.key_space,
            "elapsed_ms": elapsed.as_millis(),
            "qps": success as f64 / elapsed.as_secs_f64(),
            "latency_us": {
                "p50": percentile(50),
                "p95": percentile(95),
                "p99": percentile(99),
            },
            "dns_udp": {
                "actors_opened": forwarder_metrics["dnsUdpActorsOpened"],
                "actors_closed": forwarder_metrics["dnsUdpActorsClosed"],
                "pending_current": forwarder_metrics["dnsUdpPendingCurrent"],
                "pending_maximum": forwarder_metrics["dnsUdpPendingMaximum"],
                "pending_rejected": forwarder_metrics["dnsUdpPendingRejected"],
                "queue_wait_timeouts": forwarder_metrics["dnsUdpQueueWaitTimeouts"],
                "id_exhausted": forwarder_metrics["dnsUdpIdExhausted"],
                "retries": forwarder_metrics["dnsUdpRetries"],
            },
            "trace": trace,
            "first_errors": failure_values.into_iter().take(5).collect::<Vec<_>>(),
        })
    );
}

#[tokio::test]
#[ignore = "requires an explicitly configured live DNS upstream"]
async fn resident_dns_live_upstream_pressure_uses_parameterized_upstream() {
    let Some(config) = dns_live_pressure_config_from_env() else {
        println!(
            "dns_live_pressure_result {}",
            serde_json::json!({
                "status": "skipped",
                "reason": format!("{DNS_LIVE_PRESSURE_ENABLE_ENV} is not enabled"),
            })
        );
        return;
    };

    let input = dns_live_pressure_config_input(&config);
    let parsed = parse_config(&input);
    let geodata = test_geodata();
    let mut plan = build_resident_dns_plan(&parsed, &geodata).unwrap();
    if config.proxy.is_some() {
        let runtime_plan = build_resident_dataplane_plan(&parsed).unwrap();
        let matcher =
            build_resident_userspace_routing_matcher_with_geodata(&parsed, &geodata).unwrap();
        let router = ResidentDnsUpstreamRouter::new(
            matcher,
            ResidentDnsProxyGroupSelector::shared(share_resident_proxy_groups(
                runtime_plan.proxies.clone(),
            )),
            parsed.global.so_mark_from_dae,
            None,
        );
        plan = plan.with_upstream_routing(Some(Arc::new(router)));
    }
    let plan = Arc::new(plan);
    let semaphore = Arc::new(tokio::sync::Semaphore::new(config.concurrency));
    let latencies = Arc::new(Mutex::new(Vec::with_capacity(config.total)));
    let failures = Arc::new(Mutex::new(Vec::<String>::new()));
    let trace_qname = dns_pressure_qname(&config.qname_prefix, 0, &config.qname_suffix);
    let trace_query = build_dns_query_packet(1, &trace_qname, config.qtype).unwrap();
    let trace_request = DnsPacketView::parse(&trace_query).unwrap();
    let started = std::time::Instant::now();
    let trace_started = std::time::Instant::now();
    let trace =
        match handle_resident_dns_local_trace_async(&plan, config.original_dst, &trace_query).await
        {
            Ok(result) => {
                if let Err(err) =
                    validate_dns_response_for_request(&trace_request, &result.response, true)
                {
                    failures
                        .lock()
                        .unwrap()
                        .push(format!("{trace_qname}: {err}"));
                } else {
                    latencies
                        .lock()
                        .unwrap()
                        .push(trace_started.elapsed().as_micros());
                }
                dns_pressure_trace_json(&result.trace)
            }
            Err(err) => {
                failures
                    .lock()
                    .unwrap()
                    .push(format!("{trace_qname}: {err}"));
                serde_json::json!({"status": "fail", "error": err})
            }
        };
    let mut tasks = Vec::with_capacity(config.total);

    for index in 1..config.total {
        let permit = Arc::clone(&semaphore).acquire_owned().await.unwrap();
        let plan = Arc::clone(&plan);
        let latencies = Arc::clone(&latencies);
        let failures = Arc::clone(&failures);
        let qname = dns_pressure_qname(&config.qname_prefix, index, &config.qname_suffix);
        let qtype = config.qtype;
        let original_dst = config.original_dst;
        tasks.push(tokio::spawn(async move {
            let _permit = permit;
            let query =
                build_dns_query_packet((index as u16).wrapping_add(1), &qname, qtype).unwrap();
            let request = DnsPacketView::parse(&query).unwrap();
            let query_started = std::time::Instant::now();
            match handle_resident_dns_udp_async(&plan, original_dst, &query).await {
                Ok(response) => {
                    if let Err(err) = validate_dns_response_for_request(&request, &response, true) {
                        failures.lock().unwrap().push(format!("{qname}: {err}"));
                    } else {
                        latencies
                            .lock()
                            .unwrap()
                            .push(query_started.elapsed().as_micros());
                    }
                }
                Err(err) => {
                    failures.lock().unwrap().push(format!("{qname}: {err}"));
                }
            }
        }));
    }

    for task in tasks {
        task.await.unwrap();
    }
    let elapsed = started.elapsed();
    let mut latency_values = latencies.lock().unwrap().clone();
    latency_values.sort_unstable();
    let success = latency_values.len();
    let failure_values = failures.lock().unwrap().clone();
    let failure = failure_values.len();
    let percentile = |percent: usize| -> u128 {
        if latency_values.is_empty() {
            return 0;
        }
        let rank = latency_values
            .len()
            .saturating_sub(1)
            .saturating_mul(percent)
            / 100;
        latency_values[rank]
    };
    println!(
        "dns_live_pressure_result {}",
        serde_json::json!({
            "status": if failure == 0 && success == config.total { "pass" } else { "fail" },
            "total": config.total,
            "concurrency": config.concurrency,
            "success": success,
            "failure": failure,
            "elapsed_ms": elapsed.as_millis(),
            "qps": success as f64 / elapsed.as_secs_f64(),
            "latency_us": {
                "p50": percentile(50),
                "p95": percentile(95),
                "p99": percentile(99),
            },
            "trace": trace,
            "first_errors": failure_values.into_iter().take(5).collect::<Vec<_>>(),
        })
    );
}

struct DnsPressureConfig {
    bind_ip: IpAddr,
    total: usize,
    concurrency: usize,
    qname_prefix: String,
    qname_suffix: String,
    qtype: u16,
    upstream_tag: String,
    upstream_scheme: String,
    response_ip: IpAddr,
    response_ttl: u32,
    direct_shards: Option<usize>,
    key_space: usize,
}

struct DnsLivePressureConfig {
    total: usize,
    concurrency: usize,
    qname_prefix: String,
    qname_suffix: String,
    qtype: u16,
    upstream_tag: String,
    upstream_link: String,
    original_dst: SocketAddr,
    proxy: Option<DnsLivePressureProxyConfig>,
}

struct DnsLivePressureProxyConfig {
    node_tag: String,
    group_name: String,
    link: String,
    upstream_host_match: String,
}

fn dns_pressure_config_from_env() -> Option<DnsPressureConfig> {
    if std::env::var(DNS_PRESSURE_ENABLE_ENV).ok().as_deref() != Some("1") {
        return None;
    }
    Some(DnsPressureConfig {
        bind_ip: dns_pressure_env(DNS_PRESSURE_BIND_IP_ENV).parse().unwrap(),
        total: dns_pressure_env(DNS_PRESSURE_TOTAL_ENV)
            .parse::<usize>()
            .unwrap()
            .max(1),
        concurrency: dns_pressure_env(DNS_PRESSURE_CONCURRENCY_ENV)
            .parse::<usize>()
            .unwrap()
            .max(1),
        qname_prefix: dns_pressure_env(DNS_PRESSURE_QNAME_PREFIX_ENV),
        qname_suffix: dns_pressure_env(DNS_PRESSURE_QNAME_SUFFIX_ENV),
        qtype: dns_pressure_env(DNS_PRESSURE_QTYPE_ENV).parse().unwrap(),
        upstream_tag: dns_pressure_env(DNS_PRESSURE_UPSTREAM_TAG_ENV),
        upstream_scheme: dns_pressure_env(DNS_PRESSURE_UPSTREAM_SCHEME_ENV),
        response_ip: dns_pressure_env(DNS_PRESSURE_RESPONSE_IP_ENV)
            .parse()
            .unwrap(),
        response_ttl: dns_pressure_env(DNS_PRESSURE_RESPONSE_TTL_ENV)
            .parse()
            .unwrap(),
        direct_shards: std::env::var(DNS_PRESSURE_DIRECT_SHARDS_ENV)
            .ok()
            .map(|value| value.parse::<usize>().unwrap().max(1)),
        key_space: std::env::var(DNS_PRESSURE_KEY_SPACE_ENV)
            .ok()
            .map(|value| value.parse::<usize>().unwrap().max(1))
            .unwrap_or_else(|| {
                dns_pressure_env(DNS_PRESSURE_TOTAL_ENV)
                    .parse::<usize>()
                    .unwrap()
                    .max(1)
            }),
    })
}

fn dns_live_pressure_config_from_env() -> Option<DnsLivePressureConfig> {
    if std::env::var(DNS_LIVE_PRESSURE_ENABLE_ENV).ok().as_deref() != Some("1") {
        return None;
    }
    let proxy = match std::env::var(DNS_LIVE_PRESSURE_PROXY_LINK_ENV) {
        Ok(link) if !link.trim().is_empty() => Some(DnsLivePressureProxyConfig {
            node_tag: dns_pressure_env(DNS_LIVE_PRESSURE_PROXY_NODE_TAG_ENV),
            group_name: dns_pressure_env(DNS_LIVE_PRESSURE_PROXY_GROUP_ENV),
            link,
            upstream_host_match: dns_pressure_env(DNS_LIVE_PRESSURE_UPSTREAM_HOST_MATCH_ENV),
        }),
        _ => None,
    };
    Some(DnsLivePressureConfig {
        total: dns_pressure_env(DNS_LIVE_PRESSURE_TOTAL_ENV)
            .parse::<usize>()
            .unwrap()
            .max(1),
        concurrency: dns_pressure_env(DNS_LIVE_PRESSURE_CONCURRENCY_ENV)
            .parse::<usize>()
            .unwrap()
            .max(1),
        qname_prefix: dns_pressure_env(DNS_LIVE_PRESSURE_QNAME_PREFIX_ENV),
        qname_suffix: dns_pressure_env(DNS_LIVE_PRESSURE_QNAME_SUFFIX_ENV),
        qtype: dns_pressure_env(DNS_LIVE_PRESSURE_QTYPE_ENV)
            .parse()
            .unwrap(),
        upstream_tag: dns_pressure_env(DNS_LIVE_PRESSURE_UPSTREAM_TAG_ENV),
        upstream_link: dns_pressure_env(DNS_LIVE_PRESSURE_UPSTREAM_LINK_ENV),
        original_dst: dns_pressure_env(DNS_LIVE_PRESSURE_ORIGINAL_DST_ENV)
            .parse()
            .unwrap(),
        proxy,
    })
}

fn dns_live_pressure_config_input(config: &DnsLivePressureConfig) -> String {
    let base = r#"
        global {}
        __NODE__
        __GROUP__
        routing {
          __ROUTING__
        }
        dns {
          upstream {
            __UPSTREAM_TAG__: '__UPSTREAM_LINK__'
          }
          routing {
            request {
              fallback: __UPSTREAM_TAG__
            }
          }
        }
        "#;
    let (node, group, routing) = match &config.proxy {
        Some(proxy) => (
            r#"
        node {
          __PROXY_NODE_TAG__: '__PROXY_LINK__'
        }
        "#
            .to_owned()
            .replace("__PROXY_NODE_TAG__", &proxy.node_tag)
            .replace("__PROXY_LINK__", &proxy.link),
            r#"
        group {
          __PROXY_GROUP__ {
            filter: name(__PROXY_NODE_TAG__)
            policy: fixed(0)
          }
        }
        "#
            .to_owned()
            .replace("__PROXY_GROUP__", &proxy.group_name)
            .replace("__PROXY_NODE_TAG__", &proxy.node_tag),
            r#"
          domain(full: __UPSTREAM_HOST_MATCH__) -> __PROXY_GROUP__
          fallback: direct
        "#
            .to_owned()
            .replace("__UPSTREAM_HOST_MATCH__", &proxy.upstream_host_match)
            .replace("__PROXY_GROUP__", &proxy.group_name),
        ),
        None => (String::new(), String::new(), String::new()),
    };
    base.replace("__NODE__", &node)
        .replace("__GROUP__", &group)
        .replace("__ROUTING__", &routing)
        .replace("__UPSTREAM_TAG__", &config.upstream_tag)
        .replace("__UPSTREAM_LINK__", &config.upstream_link)
}

fn dns_pressure_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|err| panic!("{name} is required for DNS pressure: {err}"))
}

fn dns_pressure_qname(prefix: &str, index: usize, suffix: &str) -> String {
    format!("{prefix}-{index}.{suffix}")
}

fn dns_pressure_trace_json(trace: &ResidentDnsTraceSummary) -> serde_json::Value {
    serde_json::json!({
        "qname": &trace.qname,
        "qtype": trace.qtype,
        "qclass": trace.qclass,
        "cache": &trace.cache,
        "request_routing": &trace.request_routing,
        "response_routing": &trace.response_routing,
        "upstream": &trace.upstream,
        "upstream_scheme": trace.upstream_scheme,
        "upstream_chain": &trace.upstream_chain,
        "reroutes": trace.reroutes,
        "fallback": trace.fallback,
        "rcode": trace.rcode,
        "total_ms": trace.total_ms,
        "cache_ms": trace.cache_ms,
        "routing_ms": trace.routing_ms,
        "upstream_ms": trace.upstream_ms,
        "transport_attempts": trace.transport_attempts.iter().map(|attempt| {
            serde_json::json!({
                "upstream": &attempt.upstream,
                "scheme": attempt.scheme,
                "target": &attempt.target,
                "target_family": attempt.target_family,
                "l4proto": attempt.l4proto,
                "route": attempt.route,
                "elapsed_ms": attempt.elapsed_ms,
                "outcome": attempt.outcome,
                "error": &attempt.error,
            })
        }).collect::<Vec<_>>(),
    })
}
