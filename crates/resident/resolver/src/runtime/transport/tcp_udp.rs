use super::super::*;
use super::ResidentDnsTransportError;
use super::plain::{
    forward_dns_tcp_to_routed_target_async, forward_dns_udp_to_routed_target_async,
};
use super::route::{
    ResidentDnsUpstreamRoutedTarget, dns_upstream_targets_failed,
    race_dns_upstream_targets_with_refresh, refresh_dns_upstream_targets,
    resolved_upstream_targets, select_dns_upstream_targets,
};
use super::wire::dns_response_truncated;

mod hedge;
pub use hedge::ResidentDnsTcpUdpHedgeRegistry;

pub async fn forward_dns_tcp_udp_async(
    upstream: &ResidentDnsUpstream,
    payload: &[u8],
    plan: &ResidentDnsPlan,
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let resolved = resolved_upstream_targets(upstream, context.deadline())
        .await
        .map_err(ResidentDnsTransportError::message)?;
    let udp_selection =
        select_dns_upstream_targets(plan, upstream, resolved.as_slice(), L4Proto::Udp);
    let select_tcp_targets =
        || select_dns_upstream_targets(plan, upstream, resolved.as_slice(), L4Proto::Tcp);

    let hedge_profile = forwarders.resources.tcp_udp_hedge();
    let hedge_delay = forwarders
        .tcp_udp_hedges
        .delay(upstream.index, hedge_profile);
    let udp_started = time::Instant::now();
    let udp = forward_dns_udp_branch_async(
        upstream,
        &resolved,
        payload,
        plan,
        udp_selection,
        forwarders,
        context,
    );
    tokio::pin!(udp);

    // Each member of an explicit upstream group gets a single transport
    // attempt at a time. Truncation still falls through to TCP.
    let udp_lead_error = if response_routing::in_group() {
        match (&mut udp).await {
            Ok(response) => return Ok(response),
            Err(error) => Some(error),
        }
    } else if hedge_delay.is_zero() {
        None
    } else {
        let hedge = time::sleep(hedge_delay);
        tokio::pin!(hedge);
        tokio::select! {
            biased;
            udp_result = &mut udp => match udp_result {
                Ok(response) => {
                    forwarders.tcp_udp_hedges.record_udp_success(
                        upstream.index,
                        udp_started.elapsed(),
                        hedge_profile,
                    );
                    return Ok(response);
                }
                Err(udp_error) => Some(udp_error),
            },
            _ = &mut hedge => None,
        }
    };

    let (udp_lead_error, extra) = if udp_lead_error.is_none() {
        match budget::nested() {
            Ok(slot) => (None, slot),
            Err(()) => match (&mut udp).await {
                Ok(reply) => return Ok(reply),
                Err(error) => (Some(error), None),
            },
        }
    } else {
        (udp_lead_error, None)
    };
    if let Some(udp_error) = udp_lead_error {
        forwarders
            .tcp_udp_hedges
            .record_udp_error(upstream.index, &udp_error);
        return match forward_dns_tcp_branch_async(
            upstream,
            &resolved,
            payload,
            plan,
            select_tcp_targets(),
            forwarders,
            context,
        )
        .await
        {
            Ok(response) => Ok(response),
            Err(tcp_error) => Err(combined_tcp_udp_error(upstream, udp_error, tcp_error)),
        };
    }

    let tcp = forward_dns_tcp_branch_async(
        upstream,
        &resolved,
        payload,
        plan,
        select_tcp_targets(),
        forwarders,
        context,
    );
    let tcp = budget::scoped(extra, tcp);
    tokio::pin!(tcp);

    tokio::select! {
        udp_result = &mut udp => match udp_result {
            Ok(response) => {
                forwarders.tcp_udp_hedges.record_udp_success(
                    upstream.index,
                    udp_started.elapsed(),
                    hedge_profile,
                );
                Ok(response)
            }
            Err(udp_error) => {
                forwarders.tcp_udp_hedges.record_udp_error(upstream.index,&udp_error);
                match tcp.await {
                    Ok(response) => Ok(response),
                    Err(tcp_error) => Err(combined_tcp_udp_error(upstream, udp_error, tcp_error)),
                }
            }
        },
        tcp_result = &mut tcp => match tcp_result {
            Ok(response) => Ok(response),
            Err(tcp_error) => match (&mut udp).await {
                Ok(response) => {
                    forwarders.tcp_udp_hedges.record_udp_success(
                        upstream.index,
                        udp_started.elapsed(),
                        hedge_profile,
                    );
                    Ok(response)
                }
                Err(udp_error) => {
                    forwarders.tcp_udp_hedges.record_udp_error(upstream.index,&udp_error);
                    Err(combined_tcp_udp_error(upstream, udp_error, tcp_error))
                }
            },
        },
    }
}

async fn forward_dns_udp_branch_async(
    upstream: &ResidentDnsUpstream,
    resolved: &ResidentDnsResolvedTargetSnapshot,
    payload: &[u8],
    plan: &ResidentDnsPlan,
    selection: Result<(Vec<ResidentDnsUpstreamRoutedTarget>, Vec<String>), String>,
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let (targets, mut failures) = selection.map_err(|error| {
        ResidentDnsTransportError::message(format!("select UDP branch: {error}"))
    })?;
    if targets.is_empty() {
        failures.push(format!(
            "UDP branch for upstream {} {} had no target attempted",
            upstream.tag, upstream.target.authority
        ));
    }
    race_dns_upstream_targets_with_refresh(
        upstream,
        resolved,
        "forward DNS tcp+udp UDP branch to",
        targets,
        failures,
        forwarders.resources.upstream_candidate_race_width(),
        context,
        || async {
            refresh_dns_upstream_targets(plan, upstream, resolved, L4Proto::Udp, context.deadline())
                .await
        },
        |target| async move {
            let remote = target.target;
            let response = forward_dns_udp_to_routed_target_async(
                upstream, target, payload, forwarders, context,
            )
            .await?;
            if dns_response_truncated(&response) {
                // Validate the UDP transaction before switching transports, even
                // when the datagram arrived through a proxy rather than our mux.
                dns::validate_dns_packet_response_for_request(payload, Some(&response), true)
                    .map_err(|err| {
                        ResidentDnsTransportError::protocol(format!(
                            "invalid UDP TC response: {err}"
                        ))
                    })?;
                response_routing::record_truncation(plan);
                Err(ResidentDnsTransportError::udp_truncated(remote))
            } else {
                Ok(response)
            }
        },
    )
    .await
}

async fn forward_dns_tcp_branch_async(
    upstream: &ResidentDnsUpstream,
    resolved: &ResidentDnsResolvedTargetSnapshot,
    payload: &[u8],
    plan: &ResidentDnsPlan,
    selection: Result<(Vec<ResidentDnsUpstreamRoutedTarget>, Vec<String>), String>,
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    let (targets, mut failures) = selection.map_err(|error| {
        ResidentDnsTransportError::message(format!("select TCP branch: {error}"))
    })?;
    if targets.is_empty() {
        failures.push(format!(
            "TCP branch for upstream {} {} had no target attempted",
            upstream.tag, upstream.target.authority
        ));
    }
    exchanges::TCP_FALLBACK
        .scope(
            (),
            race_dns_upstream_targets_with_refresh(
                upstream,
                resolved,
                "forward DNS tcp+udp TCP branch to",
                targets,
                failures,
                forwarders.resources.upstream_candidate_race_width(),
                context,
                || async {
                    refresh_dns_upstream_targets(
                        plan,
                        upstream,
                        resolved,
                        L4Proto::Tcp,
                        context.deadline(),
                    )
                    .await
                },
                |target| async move {
                    forward_dns_tcp_to_routed_target_async(
                        upstream, target, payload, forwarders, context,
                    )
                    .await
                },
            ),
        )
        .await
}

fn combined_tcp_udp_error(
    upstream: &ResidentDnsUpstream,
    udp: ResidentDnsTransportError,
    tcp: ResidentDnsTransportError,
) -> ResidentDnsTransportError {
    let detail = dns_upstream_targets_failed(
        upstream,
        "forward DNS tcp+udp to",
        vec![format!("UDP branch: {udp}"), format!("TCP branch: {tcp}")],
    );
    if udp.allows_stale_response() && tcp.allows_stale_response() {
        ResidentDnsTransportError::response_timeout(detail)
    } else {
        ResidentDnsTransportError::message(detail)
    }
}
