use super::super::upstream_model::ResidentDnsTargetRefreshError;
use super::super::*;
use super::ResidentDnsTransportError;
use futures_util::{StreamExt, stream::FuturesUnordered};

pub async fn resolved_upstream_targets(
    upstream: &ResidentDnsUpstream,
    deadline: time::Instant,
) -> Result<ResidentDnsResolvedTargetSnapshot, String> {
    tokio::time::timeout_at(deadline, upstream.target.resolve_addrs())
        .await
        .map_err(|_| "DNS upstream target resolution deadline expired".to_owned())?
}

pub async fn refresh_dns_upstream_targets(
    plan: &ResidentDnsPlan,
    upstream: &ResidentDnsUpstream,
    resolved: &ResidentDnsResolvedTargetSnapshot,
    l4proto: L4Proto,
    deadline: time::Instant,
) -> Result<
    Option<(
        ResidentDnsResolvedTargetSnapshot,
        Vec<ResidentDnsUpstreamRoutedTarget>,
        Vec<String>,
    )>,
    ResidentDnsTargetRefreshError,
> {
    let Some(fresh) = upstream
        .target
        .refresh_after_stale_failure_and_resolve(resolved, deadline)
        .await?
    else {
        return Ok(None);
    };
    let (targets, failures) =
        select_dns_upstream_targets(plan, upstream, fresh.as_slice(), l4proto)
            .map_err(ResidentDnsTargetRefreshError::Resolver)?;
    Ok(Some((fresh, targets, failures)))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResidentDnsUpstreamCandidate {
    pub target: SocketAddr,
    pub l4proto: L4Proto,
}

#[derive(Clone, Debug)]
pub struct ResidentDnsUpstreamRoutedTarget {
    pub target: SocketAddr,
    pub selection: ResidentDnsUpstreamSelection,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ResidentDnsUpstreamRouteKind {
    Direct,
    Proxy,
}

#[derive(Clone, Debug)]
struct ResidentDnsUpstreamRouteCandidate {
    order: usize,
    target: SocketAddr,
    selection: ResidentDnsUpstreamSelection,
    route_kind: ResidentDnsUpstreamRouteKind,
    requested_network_type: NetworkType,
    selected_network_type: NetworkType,
    latency_ms: i64,
    family_preference_rank: u8,
}

impl ResidentDnsUpstreamRouteCandidate {
    fn target_family_matches_selection(&self) -> bool {
        self.requested_network_type.ipversion == self.selected_network_type.ipversion
    }

    fn into_routed_target(self) -> ResidentDnsUpstreamRoutedTarget {
        ResidentDnsUpstreamRoutedTarget {
            target: self.target,
            selection: self.selection,
        }
    }
}

pub fn dns_upstream_candidates_for_l4protos(
    targets: &[SocketAddr],
    l4protos: &[L4Proto],
) -> Vec<ResidentDnsUpstreamCandidate> {
    let mut candidates = Vec::with_capacity(targets.len().saturating_mul(l4protos.len()));
    for l4proto in l4protos {
        for target in targets {
            candidates.push(ResidentDnsUpstreamCandidate {
                target: *target,
                l4proto: *l4proto,
            });
        }
    }
    candidates
}

pub fn select_dns_upstream_targets(
    plan: &ResidentDnsPlan,
    upstream: &ResidentDnsUpstream,
    targets: impl AsRef<[SocketAddr]>,
    l4proto: L4Proto,
) -> Result<(Vec<ResidentDnsUpstreamRoutedTarget>, Vec<String>), String> {
    let targets = targets.as_ref();
    if let Some(selected) = ecs::pinned(upstream.index, targets, l4proto) {
        return Ok(selected);
    }
    if let &[target] = targets {
        return select_dns_upstream_route_candidate(plan, upstream, target, l4proto, 0)
            .map(|candidate| (vec![candidate.into_routed_target()], Vec::new()))
            .map_err(|err| {
                dns_upstream_targets_failed(
                    upstream,
                    "select DNS upstream target for",
                    vec![format!("{target} {}: {err}", l4proto.as_str())],
                )
            });
    }
    let targets = order_dns_upstream_targets_by_preference(plan, targets.to_vec());
    select_dns_upstream_candidates(
        plan,
        upstream,
        dns_upstream_candidates_for_l4protos(&targets, &[l4proto]),
    )
}

pub fn select_dns_upstream_candidates(
    plan: &ResidentDnsPlan,
    upstream: &ResidentDnsUpstream,
    candidates: Vec<ResidentDnsUpstreamCandidate>,
) -> Result<(Vec<ResidentDnsUpstreamRoutedTarget>, Vec<String>), String> {
    let mut failures = Vec::new();
    let mut routed_candidates = Vec::new();
    for (order, candidate) in candidates.into_iter().enumerate() {
        match select_dns_upstream_route_candidate(
            plan,
            upstream,
            candidate.target,
            candidate.l4proto,
            order,
        ) {
            Ok(candidate) => routed_candidates.push(candidate),
            Err(err) => failures.push(format!(
                "{} {}: {err}",
                candidate.target,
                candidate.l4proto.as_str()
            )),
        }
    }
    routed_candidates.sort_by(compare_dns_upstream_route_candidates);
    let routed = routed_candidates
        .into_iter()
        .map(ResidentDnsUpstreamRouteCandidate::into_routed_target)
        .collect::<Vec<_>>();
    if routed.is_empty() {
        return Err(dns_upstream_targets_failed(
            upstream,
            "select DNS upstream target for",
            failures,
        ));
    }
    Ok((routed, failures))
}

fn select_dns_upstream_route_candidate(
    plan: &ResidentDnsPlan,
    upstream: &ResidentDnsUpstream,
    target: SocketAddr,
    l4proto: L4Proto,
    order: usize,
) -> Result<ResidentDnsUpstreamRouteCandidate, String> {
    let requested_network_type = dns_upstream_proxy_network_type(target, l4proto);
    let Some(router) = plan.upstream_router.as_ref() else {
        return Ok(ResidentDnsUpstreamRouteCandidate {
            order,
            target,
            selection: ResidentDnsUpstreamSelection::Direct { mark: plan.mark },
            route_kind: ResidentDnsUpstreamRouteKind::Direct,
            requested_network_type,
            selected_network_type: requested_network_type,
            latency_ms: 0,
            family_preference_rank: family_preference_rank(target, plan.ipversion_prefer),
        });
    };
    let selected = router.select_candidate(upstream, target, l4proto, requested_network_type)?;
    let route_kind = match &selected.selection {
        ResidentDnsUpstreamSelection::Direct { .. } => ResidentDnsUpstreamRouteKind::Direct,
        ResidentDnsUpstreamSelection::Proxy { .. } => ResidentDnsUpstreamRouteKind::Proxy,
    };
    Ok(ResidentDnsUpstreamRouteCandidate {
        order,
        target,
        selection: selected.selection,
        route_kind,
        requested_network_type,
        selected_network_type: selected.network_type,
        latency_ms: selected.latency_ms,
        family_preference_rank: family_preference_rank(target, plan.ipversion_prefer),
    })
}

fn order_dns_upstream_targets_by_preference(
    plan: &ResidentDnsPlan,
    targets: Vec<SocketAddr>,
) -> Vec<SocketAddr> {
    let Some(preferred_qtype) = plan.ipversion_prefer else {
        return targets;
    };
    let preferred_ipv6 = preferred_qtype == DNS_QTYPE_AAAA;
    let mut preferred = Vec::with_capacity(targets.len());
    let mut fallback = Vec::with_capacity(targets.len());
    for target in targets {
        if target.is_ipv6() == preferred_ipv6 {
            preferred.push(target);
        } else {
            fallback.push(target);
        }
    }
    preferred.extend(fallback);
    preferred
}

fn family_preference_rank(target: SocketAddr, preferred_qtype: Option<u16>) -> u8 {
    match preferred_qtype {
        Some(DNS_QTYPE_A) if target.is_ipv4() => 0,
        Some(DNS_QTYPE_AAAA) if target.is_ipv6() => 0,
        Some(_) => 1,
        None => 0,
    }
}

fn compare_dns_upstream_route_candidates(
    left: &ResidentDnsUpstreamRouteCandidate,
    right: &ResidentDnsUpstreamRouteCandidate,
) -> std::cmp::Ordering {
    if left.route_kind != ResidentDnsUpstreamRouteKind::Proxy
        || right.route_kind != ResidentDnsUpstreamRouteKind::Proxy
    {
        return left.order.cmp(&right.order);
    }
    match left
        .family_preference_rank
        .cmp(&right.family_preference_rank)
    {
        std::cmp::Ordering::Equal => {}
        ordering => return ordering,
    }
    match left.latency_ms.cmp(&right.latency_ms) {
        std::cmp::Ordering::Equal => {}
        ordering => return ordering,
    }
    match (
        left.target_family_matches_selection(),
        right.target_family_matches_selection(),
    ) {
        (true, false) => return std::cmp::Ordering::Less,
        (false, true) => return std::cmp::Ordering::Greater,
        _ => {}
    }
    left.order.cmp(&right.order)
}

pub fn dns_upstream_targets_failed(
    upstream: &ResidentDnsUpstream,
    operation: &str,
    failures: Vec<String>,
) -> String {
    let detail = if failures.is_empty() {
        "no target attempted".to_owned()
    } else {
        failures.join("; ")
    };
    format!(
        "{operation} upstream {} {} failed for all resolved targets: {detail}",
        upstream.tag, upstream.target.authority
    )
}

/// Race DNS candidates and, when a stale snapshot is proven dead, refresh the
/// target cache and retry the current request once with the newly published
/// candidates. The attempt closure is reused so its request context/deadline
/// remains unchanged; transport implementations enforce the original absolute
/// deadline through that context.
#[allow(clippy::too_many_arguments)]
pub async fn race_dns_upstream_targets_with_refresh<F, Fut, R, RFut>(
    upstream: &ResidentDnsUpstream,
    _resolved: &ResidentDnsResolvedTargetSnapshot,
    operation: &str,
    targets: Vec<ResidentDnsUpstreamRoutedTarget>,
    failures: Vec<String>,
    width: usize,
    context: ProxyDnsRequestContext,
    refresh: R,
    attempt: F,
) -> Result<Vec<u8>, ResidentDnsTransportError>
where
    F: Fn(ResidentDnsUpstreamRoutedTarget) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<u8>, ResidentDnsTransportError>>,
    R: Fn() -> RFut,
    RFut: std::future::Future<
            Output = Result<
                Option<(
                    ResidentDnsResolvedTargetSnapshot,
                    Vec<ResidentDnsUpstreamRoutedTarget>,
                    Vec<String>,
                )>,
                ResidentDnsTargetRefreshError,
            >,
        >,
{
    let width = if response_routing::in_group() {
        1
    } else {
        width
    };
    let fallback = exchanges::TCP_FALLBACK.try_with(|_| ()).is_ok();
    let submit = |target| async {
        exchanges::charge(Some(upstream.index), fallback)?;
        attempt(target).await
    };
    let mut current_targets = targets;
    let mut current_failures = failures;
    for pass in 0..=1 {
        let mut remaining = current_targets.into_iter();
        // A single endpoint needs no ready queue or child task waker. Keep
        // exchange accounting, stale refresh and error handling common.
        let mut single = if remaining.len() == 1 {
            remaining.next()
        } else {
            None
        };
        let mut attempts = (single.is_none()).then(FuturesUnordered::new);
        let mut attempted = 0_usize;
        let had_failures = !current_failures.is_empty();
        let mut only_capacity = true;
        let mut every_attempt_invalidates_stale = true;
        let mut every_attempt_allows_stale_response = true;
        let mut truncated_error = None;
        if let Some(attempts) = &mut attempts {
            for _ in 0..width.max(1) {
                if remaining.len() == 0 {
                    break;
                }
                let lease = if attempts.is_empty() {
                    None
                } else {
                    let Ok(extra) = budget::nested() else { break };
                    extra
                };
                if let Some(target) = remaining.next() {
                    attempts.push(budget::scoped(lease, submit(target)));
                }
            }
        }
        loop {
            let result = if let Some(target) = single.take() {
                Box::pin(submit(target)).await
            } else if let Some(attempts) = &mut attempts {
                let Some(result) = attempts.next().await else {
                    break;
                };
                result
            } else {
                break;
            };
            match result {
                Ok(response) => return Ok(response),
                Err(error) => {
                    if !error.allows_next_candidate() {
                        return Err(error);
                    }
                    attempted += 1;
                    // A local ID miss neither grants stale eligibility nor
                    // masks a timeout on a different address. Never refresh
                    // a target set for which we couldn't try every address.
                    every_attempt_invalidates_stale &= error.invalidates_stale_target();
                    if !matches!(error, ResidentDnsTransportError::UdpIdExhausted) {
                        only_capacity = false;
                        every_attempt_allows_stale_response &= error.allows_stale_response();
                    }
                    if error.is_udp_truncated() {
                        truncated_error = Some(error);
                    } else {
                        current_failures.push(error.to_string());
                    }
                }
            }
            if remaining.len() > 0
                && let Some(attempts) = &mut attempts
            {
                // The surviving address may own the extra permit. Transfer
                // the base permit only after the last live attempt finishes.
                let admission = if attempts.is_empty() {
                    Ok(None)
                } else {
                    budget::nested()
                };
                if let Ok(lease) = admission
                    && let Some(target) = remaining.next()
                {
                    attempts.push(budget::scoped(lease, submit(target)));
                }
            }
        }

        if attempted > 0 && every_attempt_invalidates_stale && pass == 0 {
            // Every attempted connection already failed. A deadline while
            // refreshing the targets must preserve that transport failure
            // for callers that can serve a retained positive answer.
            let retry_timeout = || {
                ResidentDnsTransportError::response_timeout(format!(
                    "{operation}: {}",
                    ProxyDnsRequestError::deadline(ProxyDnsRequestStage::Retry)
                ))
            };
            if context.ensure(ProxyDnsRequestStage::Retry).is_err() {
                return Err(retry_timeout());
            }
            let refreshed = match tokio::time::timeout_at(context.deadline(), refresh()).await {
                Ok(result) => result,
                Err(_) => {
                    return Err(retry_timeout());
                }
            };
            match refreshed {
                Ok(Some((_fresh_resolved, fresh_targets, fresh_failures))) => {
                    current_targets = fresh_targets;
                    current_failures = fresh_failures;
                    continue;
                }
                Ok(None) => {}
                Err(ResidentDnsTargetRefreshError::Deadline) => {
                    return Err(retry_timeout());
                }
                Err(ResidentDnsTargetRefreshError::Resolver(error)) => {
                    return Err(ResidentDnsTransportError::refresh(format!(
                        "{operation} stale target refresh failed: {error}"
                    )));
                }
            }
        }
        if let Some(error) = truncated_error {
            return Err(error);
        }
        if attempted > 0 && only_capacity && !had_failures {
            return Err(ResidentDnsTransportError::UdpIdExhausted);
        }
        let detail = dns_upstream_targets_failed(upstream, operation, current_failures);
        return Err(if !only_capacity && every_attempt_allows_stale_response {
            ResidentDnsTransportError::response_timeout(detail)
        } else {
            ResidentDnsTransportError::message(detail)
        });
    }
    unreachable!("bounded stale retry loop exhausted")
}

fn dns_upstream_proxy_network_type(target: SocketAddr, l4proto: L4Proto) -> NetworkType {
    match (l4proto, target.is_ipv6()) {
        (L4Proto::Tcp, false) => NetworkType::TCP4,
        (L4Proto::Tcp, true) => NetworkType::TCP6,
        (L4Proto::Udp, false) => NetworkType::DNS_UDP4,
        (L4Proto::Udp, true) => NetworkType::DNS_UDP6,
    }
}

#[cfg(all(test, feature = "dns-runtime-tests"))]
#[path = "../../../tests/unit/runtime/transport/route.rs"]
mod tests;
