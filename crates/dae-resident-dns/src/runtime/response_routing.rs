use super::*;

pub(super) async fn resolve_dns_response_routing(
    plan: &ResidentDnsPlan,
    request_payload: &[u8],
    request: &DnsPacketView<'_>,
    mut upstream: ResidentDnsUpstream,
    cache_key: &ResidentDnsResponseCacheKey,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, String> {
    for _ in 0..DNS_RESPONSE_REROUTE_LIMIT {
        plan.cache.record_upstream_exchange();
        let response = match forward_dns_to_upstream_async(
            &upstream,
            request_payload,
            plan,
            &plan.forwarders,
            context,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                if error.allows_stale_response()
                    && let Some(stale) = plan.cache.stale_response(cache_key, request)
                {
                    return Ok(stale);
                }
                return Err(error.to_string());
            }
        };
        validate_dns_response_for_request(
            request,
            &response,
            upstream.scheme.requires_dns_response_id_match(),
        )?;
        let response_action = select_response_action(plan, request, &response, &upstream)?;
        match response_action {
            ResidentDnsResponseAction::Accept => {
                if response[3] & 0x0f == 2
                    && let Some(stale) = plan.cache.stale_response(cache_key, request)
                {
                    return Ok(stale);
                }
                record_accepted_dns_response_async(plan, cache_key, &response, context).await?;
                return Ok(response);
            }
            ResidentDnsResponseAction::Reject => {
                return build_reject_response(request_payload, request);
            }
            ResidentDnsResponseAction::Upstream(next) => upstream = next,
        }
    }
    Err(format!(
        "dns.routing.response exceeded reroute limit of {DNS_RESPONSE_REROUTE_LIMIT}"
    ))
}

pub(super) async fn resolve_dns_response_routing_trace(
    plan: &ResidentDnsPlan,
    request_payload: &[u8],
    request: &DnsPacketView<'_>,
    mut upstream: ResidentDnsUpstream,
    cache_key: &ResidentDnsResponseCacheKey,
    mut trace: ResidentDnsTraceSummary,
    context: ProxyDnsRequestContext,
) -> Result<ResidentDnsQueryResult, String> {
    for _ in 0..DNS_RESPONSE_REROUTE_LIMIT {
        trace.push_upstream_attempt(&upstream);
        plan.cache.record_upstream_exchange();
        let response = match forward_dns_to_upstream_async(
            &upstream,
            request_payload,
            plan,
            &plan.forwarders,
            context,
        )
        .await
        {
            Ok(response) => response,
            Err(error) => {
                if error.allows_stale_response()
                    && let Some(stale) = plan.cache.stale_response(cache_key, request)
                {
                    trace.cache = "stale".to_owned();
                    return Ok(trace.finish(stale, "DNS upstream transport failed"));
                }
                return Err(error.to_string());
            }
        };
        validate_dns_response_for_request(
            request,
            &response,
            upstream.scheme.requires_dns_response_id_match(),
        )?;
        let routing_started = Instant::now();
        let response_action = select_response_action(plan, request, &response, &upstream)?;
        trace.set_response_action(&response_action);
        trace.add_routing_elapsed(routing_started);
        match response_action {
            ResidentDnsResponseAction::Accept => {
                if response[3] & 0x0f == 2
                    && let Some(stale) = plan.cache.stale_response(cache_key, request)
                {
                    trace.cache = "stale".to_owned();
                    return Ok(trace.finish(stale, "DNS upstream returned SERVFAIL"));
                }
                record_accepted_dns_response_async(plan, cache_key, &response, context).await?;
                trace.response_routing = DNS_TRACE_ROUTING_ACCEPT.to_owned();
                return Ok(trace.finish(response, DNS_TRACE_REASON_UPSTREAM_ACCEPTED));
            }
            ResidentDnsResponseAction::Reject => {
                let response = build_reject_response(request_payload, request)?;
                trace.response_routing = DNS_TRACE_ROUTING_REJECT.to_owned();
                return Ok(trace.finish(response, DNS_TRACE_REASON_UPSTREAM_REJECTED));
            }
            ResidentDnsResponseAction::Upstream(next) => {
                trace.reroutes += 1;
                upstream = next;
            }
        }
    }
    Err(format!(
        "dns.routing.response exceeded reroute limit of {DNS_RESPONSE_REROUTE_LIMIT}"
    ))
}
