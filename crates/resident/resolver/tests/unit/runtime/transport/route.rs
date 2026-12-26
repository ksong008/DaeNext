use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn route_candidate(
    order: usize,
    target: SocketAddr,
    route_kind: ResidentDnsUpstreamRouteKind,
    requested_network_type: NetworkType,
    selected_network_type: NetworkType,
    latency_ms: i64,
) -> ResidentDnsUpstreamRouteCandidate {
    ResidentDnsUpstreamRouteCandidate {
        order,
        target,
        selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        route_kind,
        requested_network_type,
        selected_network_type,
        latency_ms,
        family_preference_rank: 0,
    }
}

fn dns_upstream_target_v4() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DNS_DEFAULT_PORT)
}

fn dns_upstream_target_v6() -> SocketAddr {
    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), DNS_DEFAULT_PORT)
}

fn test_upstream() -> ResidentDnsUpstream {
    ResidentDnsUpstream {
        index: 0,
        tag: "candidate-race".to_owned(),
        target: ResidentDnsUpstreamTarget {
            authority: Arc::from("candidate-race.invalid:53"),
            host: "candidate-race.invalid".to_owned(),
            port: DNS_DEFAULT_PORT,
            literal_addr: None,
            fallback_resolver: dns_upstream_target_v4(),
            resolver_mark: 0,
            resolved_addrs: Arc::default(),
        },
        scheme: ResidentDnsUpstreamScheme::Udp,
        path: Arc::from(""),
    }
}

#[test]
fn direct_route_candidates_keep_resolved_order() {
    let mut candidates = [
        route_candidate(
            0,
            dns_upstream_target_v4(),
            ResidentDnsUpstreamRouteKind::Proxy,
            NetworkType::DNS_UDP4,
            NetworkType::DNS_UDP6,
            10,
        ),
        route_candidate(
            1,
            dns_upstream_target_v6(),
            ResidentDnsUpstreamRouteKind::Direct,
            NetworkType::DNS_UDP6,
            NetworkType::DNS_UDP6,
            0,
        ),
    ];

    candidates.sort_by(compare_dns_upstream_route_candidates);

    assert_eq!(candidates[0].target, dns_upstream_target_v4());
    assert_eq!(candidates[1].target, dns_upstream_target_v6());
}

#[test]
fn proxy_route_candidates_prefer_latency_then_matching_family() {
    let mut candidates = [
        route_candidate(
            0,
            dns_upstream_target_v4(),
            ResidentDnsUpstreamRouteKind::Proxy,
            NetworkType::DNS_UDP4,
            NetworkType::DNS_UDP6,
            10,
        ),
        route_candidate(
            1,
            dns_upstream_target_v6(),
            ResidentDnsUpstreamRouteKind::Proxy,
            NetworkType::DNS_UDP6,
            NetworkType::DNS_UDP6,
            30,
        ),
        route_candidate(
            2,
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DNS_DEFAULT_PORT),
            ResidentDnsUpstreamRouteKind::Proxy,
            NetworkType::DNS_UDP6,
            NetworkType::DNS_UDP6,
            20,
        ),
    ];

    candidates.sort_by(compare_dns_upstream_route_candidates);

    assert_eq!(
        candidates
            .iter()
            .map(|candidate| candidate.order)
            .collect::<Vec<_>>(),
        vec![0, 2, 1]
    );
}

#[test]
fn proxy_route_candidates_use_matching_family_as_tie_breaker() {
    let mut candidates = [
        route_candidate(
            0,
            dns_upstream_target_v4(),
            ResidentDnsUpstreamRouteKind::Proxy,
            NetworkType::DNS_UDP4,
            NetworkType::DNS_UDP6,
            10,
        ),
        route_candidate(
            1,
            dns_upstream_target_v6(),
            ResidentDnsUpstreamRouteKind::Proxy,
            NetworkType::DNS_UDP6,
            NetworkType::DNS_UDP6,
            10,
        ),
    ];

    candidates.sort_by(compare_dns_upstream_route_candidates);

    assert_eq!(
        candidates
            .iter()
            .map(|candidate| candidate.order)
            .collect::<Vec<_>>(),
        vec![1, 0]
    );
}

#[tokio::test]
async fn upstream_candidate_race_does_not_wait_for_an_earlier_blackhole() {
    let blackhole = dns_upstream_target_v4();
    let healthy = dns_upstream_target_v6();
    let targets = vec![
        ResidentDnsUpstreamRoutedTarget {
            target: blackhole,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        },
        ResidentDnsUpstreamRoutedTarget {
            target: healthy,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        },
    ];
    let upstream = test_upstream();
    let resolved = ResidentDnsResolvedTargetSnapshot::literal(blackhole);
    let response = time::timeout(
        Duration::from_millis(100),
        race_dns_upstream_targets_with_refresh(
            &upstream,
            &resolved,
            "race DNS fixture",
            targets,
            Vec::new(),
            2,
            ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
            || async {
                Ok::<
                    Option<(
                        ResidentDnsResolvedTargetSnapshot,
                        Vec<ResidentDnsUpstreamRoutedTarget>,
                        Vec<String>,
                    )>,
                    ResidentDnsTargetRefreshError,
                >(None)
            },
            move |target| async move {
                if target.target == blackhole {
                    std::future::pending::<Result<Vec<u8>, ResidentDnsTransportError>>().await
                } else {
                    time::sleep(Duration::from_millis(5)).await;
                    Ok(vec![0x12, 0x34, 0x81, 0x80])
                }
            },
        ),
    )
    .await
    .expect("healthy DNS candidate waited for an earlier blackhole")
    .unwrap();

    assert_eq!(response, vec![0x12, 0x34, 0x81, 0x80]);
}

#[tokio::test]
async fn fresh_target_connect_failure_refreshes_and_retries_current_request_once() {
    let stale_target = dns_upstream_target_v4();
    let fresh_target = dns_upstream_target_v6();
    let upstream = test_upstream();
    let fresh = ResidentDnsResolvedTargetSnapshot::literal(stale_target);
    let attempts = Arc::new(AtomicUsize::new(0));
    let refreshes = Arc::new(AtomicUsize::new(0));
    let response = race_dns_upstream_targets_with_refresh(
        &upstream,
        &fresh,
        "stale retry fixture",
        vec![ResidentDnsUpstreamRoutedTarget {
            target: stale_target,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        }],
        Vec::new(),
        1,
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        {
            let refreshes = Arc::clone(&refreshes);
            move || {
                refreshes.fetch_add(1, Ordering::Relaxed);
                let fresh = ResidentDnsResolvedTargetSnapshot::literal(fresh_target);
                async move {
                    Ok(Some((
                        fresh,
                        vec![ResidentDnsUpstreamRoutedTarget {
                            target: fresh_target,
                            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
                        }],
                        Vec::new(),
                    )))
                }
            }
        },
        {
            let attempts = Arc::clone(&attempts);
            move |target| {
                attempts.fetch_add(1, Ordering::Relaxed);
                async move {
                    if target.target == fresh_target {
                        Ok(vec![0x12, 0x34, 0x81, 0x80])
                    } else {
                        Err(ResidentDnsTransportError::TargetConnect(
                            "stale target refused".to_owned(),
                        ))
                    }
                }
            }
        },
    )
    .await
    .unwrap();

    assert_eq!(response, vec![0x12, 0x34, 0x81, 0x80]);
    assert_eq!(attempts.load(Ordering::Relaxed), 2);
    assert_eq!(refreshes.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn stale_refresh_does_not_start_after_request_deadline() {
    let stale_target = dns_upstream_target_v4();
    let upstream = test_upstream();
    let stale = ResidentDnsResolvedTargetSnapshot::stale_literal(stale_target);
    let refreshes = Arc::new(AtomicUsize::new(0));
    let error = race_dns_upstream_targets_with_refresh(
        &upstream,
        &stale,
        "stale deadline fixture",
        vec![ResidentDnsUpstreamRoutedTarget {
            target: stale_target,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        }],
        Vec::new(),
        1,
        ProxyDnsRequestContext::from_deadline(time::Instant::now() - Duration::from_millis(1)),
        {
            let refreshes = Arc::clone(&refreshes);
            move || {
                refreshes.fetch_add(1, Ordering::Relaxed);
                async { panic!("refresh must not start after the request deadline") }
            }
        },
        |_target| async {
            Err(ResidentDnsTransportError::proxy(
                ProxyDnsRequestError::deadline(ProxyDnsRequestStage::Connect),
            ))
        },
    )
    .await
    .unwrap_err();

    assert!(error.allows_stale_response());
    assert!(error.to_string().contains("deadline during retry"));
    assert_eq!(refreshes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn stale_refresh_failure_is_not_retried_with_old_target() {
    let stale_target = dns_upstream_target_v4();
    let upstream = test_upstream();
    let stale = ResidentDnsResolvedTargetSnapshot::stale_literal(stale_target);
    let attempts = Arc::new(AtomicUsize::new(0));
    let error = race_dns_upstream_targets_with_refresh(
        &upstream,
        &stale,
        "stale refresh failure fixture",
        vec![ResidentDnsUpstreamRoutedTarget {
            target: stale_target,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        }],
        Vec::new(),
        1,
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        || async {
            Err(ResidentDnsTargetRefreshError::Resolver(
                "resolver unavailable".to_owned(),
            ))
        },
        {
            let attempts = Arc::clone(&attempts);
            move |_target| {
                attempts.fetch_add(1, Ordering::Relaxed);
                async {
                    Err(ResidentDnsTransportError::TargetConnect(
                        "stale target refused".to_owned(),
                    ))
                }
            }
        },
    )
    .await
    .unwrap_err();

    assert!(
        matches!(error, ResidentDnsTransportError::Refresh(message) if message.contains("resolver unavailable"))
    );
    assert_eq!(attempts.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn response_timeout_does_not_evict_a_fresh_target() {
    let target = dns_upstream_target_v4();
    let upstream = test_upstream();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let error = race_dns_upstream_targets_with_refresh(
        &upstream,
        &ResidentDnsResolvedTargetSnapshot::literal(target),
        "response-timeout fixture",
        vec![ResidentDnsUpstreamRoutedTarget {
            target,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        }],
        Vec::new(),
        1,
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        {
            let refreshes = Arc::clone(&refreshes);
            move || {
                refreshes.fetch_add(1, Ordering::Relaxed);
                async { panic!("response timeout must not refresh the target") }
            }
        },
        |_target| async {
            Err(ResidentDnsTransportError::response_timeout(
                "upstream response timeout",
            ))
        },
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("response-timeout fixture"));
    assert!(error.allows_stale_response());
    assert_eq!(refreshes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn mixed_target_failures_do_not_evict_or_refresh() {
    let connect_target = dns_upstream_target_v4();
    let timeout_target = dns_upstream_target_v6();
    let upstream = test_upstream();
    let refreshes = Arc::new(AtomicUsize::new(0));
    let error = race_dns_upstream_targets_with_refresh(
        &upstream,
        &ResidentDnsResolvedTargetSnapshot::literal(connect_target),
        "mixed-error fixture",
        vec![
            ResidentDnsUpstreamRoutedTarget {
                target: connect_target,
                selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
            },
            ResidentDnsUpstreamRoutedTarget {
                target: timeout_target,
                selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
            },
        ],
        Vec::new(),
        2,
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        {
            let refreshes = Arc::clone(&refreshes);
            move || {
                refreshes.fetch_add(1, Ordering::Relaxed);
                async { panic!("mixed candidate failures must not refresh") }
            }
        },
        move |target| async move {
            if target.target == connect_target {
                Err(ResidentDnsTransportError::TargetConnect(
                    "connection refused".to_owned(),
                ))
            } else {
                Err(ResidentDnsTransportError::response_timeout(
                    "response timeout",
                ))
            }
        },
    )
    .await
    .unwrap_err();

    assert!(error.to_string().contains("mixed-error fixture"));
    assert_eq!(refreshes.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn truncation_survives_multiple_udp_targets() {
    let upstream = test_upstream();
    let targets = [dns_upstream_target_v4(), dns_upstream_target_v6()];
    let error = race_dns_upstream_targets_with_refresh(
        &upstream,
        &ResidentDnsResolvedTargetSnapshot::literal(targets[0]),
        "multiple TC",
        targets
            .into_iter()
            .map(|target| ResidentDnsUpstreamRoutedTarget {
                target,
                selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
            })
            .collect(),
        Vec::new(),
        2,
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        || async { panic!("TC is not stale") },
        |target| async move { Err(ResidentDnsTransportError::udp_truncated(target.target)) },
    )
    .await
    .unwrap_err();
    assert!(error.is_udp_truncated());
}

#[tokio::test]
async fn exhausted_udp_ids_stay_a_local_capacity_failure_after_target_selection() {
    let target = dns_upstream_target_v4();
    let error = race_dns_upstream_targets_with_refresh(
        &test_upstream(),
        &ResidentDnsResolvedTargetSnapshot::literal(target),
        "UDP capacity fixture",
        vec![ResidentDnsUpstreamRoutedTarget {
            target,
            selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
        }],
        Vec::new(),
        1,
        ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
        || async { panic!("local capacity must not refresh a target") },
        |_| async { Err(ResidentDnsTransportError::UdpIdExhausted) },
    )
    .await
    .unwrap_err();
    let failure = crate::outcome::Failure::from(error);
    assert_eq!(failure.kind, crate::outcome::Kind::Capacity);
    assert!(!failure.stale);
}

#[tokio::test]
async fn exhausted_sibling_does_not_hide_a_real_udp_timeout() {
    let first = dns_upstream_target_v4();
    let second = SocketAddr::new(first.ip(), 5353);
    for order in [[first, second], [second, first]] {
        let error = race_dns_upstream_targets_with_refresh(
            &test_upstream(),
            &ResidentDnsResolvedTargetSnapshot::literal(first),
            "mixed timeout and local capacity",
            order
                .into_iter()
                .map(|target| ResidentDnsUpstreamRoutedTarget {
                    target,
                    selection: ResidentDnsUpstreamSelection::Direct { mark: 0 },
                })
                .collect(),
            Vec::new(),
            1,
            ProxyDnsRequestContext::from_timeout(Duration::from_secs(1)),
            || async { panic!("neither invalidates a target") },
            |target| async move {
                Err(if target.target == first {
                    ResidentDnsTransportError::UdpIdExhausted
                } else {
                    ResidentDnsTransportError::response_timeout("timeout")
                })
            },
        )
        .await
        .unwrap_err();
        let failure = crate::outcome::Failure::from(error);
        assert_eq!(failure.kind, crate::outcome::Kind::Deadline);
        assert!(failure.stale);
    }
}
