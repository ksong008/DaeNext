use super::*;

pub async fn handle_resident_dns_udp_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    handle_resident_dns_request_async(plan, original_dst, payload, ResidentDnsAsisTransport::Udp)
        .await
}

pub async fn handle_resident_dns_tcp_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    handle_resident_dns_request_async(plan, original_dst, payload, ResidentDnsAsisTransport::Tcp)
        .await
}

pub async fn handle_resident_dns_local_trace_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
) -> Result<ResidentDnsQueryResult, String> {
    handle_resident_dns_bind_trace_async(plan, original_dst, payload, false).await
}

pub async fn handle_resident_dns_local_udp_trace_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
) -> Result<ResidentDnsQueryResult, String> {
    handle_resident_dns_bind_trace_async(plan, original_dst, payload, true).await
}

async fn handle_resident_dns_bind_trace_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
    udp: bool,
) -> Result<ResidentDnsQueryResult, String> {
    let request =
        DnsPacketView::parse(payload).map_err(|err| format!("parse DNS request: {err}"))?;
    if request.response() {
        return Err("DNS request expected but DNS response received".to_owned());
    }
    if request.question_count() == 0 {
        return Err("DNS request has no question".to_owned());
    }
    let trace = ResidentDnsTraceSummary::from_request(plan, &request)?;
    let (result, transport_attempts) = capture_dns_transport_trace_async(Box::pin(
        handle_resident_dns_request_without_preference_trace(
            plan,
            original_dst,
            payload,
            &request,
            None,
            trace,
        ),
    ))
    .await;
    let mut result = result?;
    if udp {
        result.response = crate::udp_response::fit_udp_response(&request, result.response)?;
    }
    result.trace.transport_attempts = transport_attempts;
    Ok(result)
}

async fn handle_resident_dns_request_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
    asis_transport: ResidentDnsAsisTransport,
) -> Result<Vec<u8>, String> {
    let request =
        DnsPacketView::parse(payload).map_err(|err| format!("parse DNS request: {err}"))?;
    if request.response() {
        return Err("DNS request expected but DNS response received".to_owned());
    }
    if request.question_count() == 0 {
        return Err("DNS request has no question".to_owned());
    }
    let response = handle_resident_dns_request_without_preference(
        plan,
        original_dst,
        payload,
        &request,
        Some(asis_transport),
    )
    .await?;
    if asis_transport == ResidentDnsAsisTransport::Udp {
        return crate::udp_response::fit_udp_response(&request, response);
    }
    Ok(response)
}

pub(super) async fn handle_resident_dns_request_without_preference(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
    request: &DnsPacketView<'_>,
    asis_transport: Option<ResidentDnsAsisTransport>,
) -> Result<Vec<u8>, String> {
    let action = select_request_action(plan, request)?;
    let context = ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT);
    if matches!(action, ResidentDnsRequestAction::Reject) {
        remove_dns_response_cache_for_request(plan, request, context).await?;
        return build_reject_response(payload, request);
    }
    if let ResidentDnsRequestAction::AsIs = action
        && asis_transport.is_none()
    {
        return Err(
                "dns request routing cannot use \"asis\" for locally bound dns listener; configure an explicit upstream instead"
                    .to_owned(),
            );
    }
    let cache_key = dns_response_cache_key_for_request_action(request, &action, original_dst)?;
    let mut cached_response = Vec::new();
    let cache_hit = plan.cache.lookup_for_current_request(
        &cache_key,
        request,
        false,
        false,
        &mut cached_response,
    )?;
    if cache_hit {
        return Ok(cached_response);
    }
    let (mut flight, _) = match flight::acquire(plan, &cache_key, request, context).await? {
        flight::Acquired::Response { response, .. } => return Ok(response),
        flight::Acquired::Leader { permit, recovered } => (permit, recovered),
    };
    let result = async {
        match action {
            ResidentDnsRequestAction::AsIs => {
                let asis_transport = asis_transport.ok_or_else(|| {
                    "asis DNS transport is unavailable for this request".to_owned()
                })?;
                plan.cache.record_upstream_exchange();
                let response = match forward_dns_asis_async(
                    original_dst,
                    payload,
                    plan.mark,
                    asis_transport,
                    &plan.forwarders,
                    context,
                )
                .await
                {
                    Ok(response) => response,
                    Err(error) => {
                        if error.allows_stale_response()
                            && let Some(stale) = plan.cache.stale_response(&cache_key, request)
                        {
                            return Ok(stale);
                        }
                        return Err(error.to_string());
                    }
                };
                validate_dns_response_for_request(request, &response, true)?;
                let response_action = select_response_action_for_upstream(
                    plan,
                    request,
                    &response,
                    DnsRequestOutboundIndex::ASIS,
                )?;
                match response_action {
                    ResidentDnsResponseAction::Accept => {
                        if response[3] & 0x0f == 2
                            && let Some(stale) = plan.cache.stale_response(&cache_key, request)
                        {
                            return Ok(stale);
                        }
                        record_accepted_dns_response_async(plan, &cache_key, &response, context)
                            .await?;
                        Ok(response)
                    }
                    ResidentDnsResponseAction::Reject => build_reject_response(payload, request),
                    ResidentDnsResponseAction::Upstream(upstream) => {
                        resolve_dns_response_routing(
                            plan, payload, request, upstream, &cache_key, context,
                        )
                        .await
                    }
                }
            }
            ResidentDnsRequestAction::Reject => unreachable!("reject handled before cache lookup"),
            ResidentDnsRequestAction::Upstream(ref upstream) => {
                resolve_dns_response_routing(
                    plan,
                    payload,
                    request,
                    upstream.clone(),
                    &cache_key,
                    context,
                )
                .await
            }
        }
    }
    .await;
    let _ = flight.publish(result.as_ref().map(Vec::as_slice).map_err(String::as_str));
    result
}

pub(super) async fn handle_resident_dns_request_without_preference_trace(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
    request: &DnsPacketView<'_>,
    asis_transport: Option<ResidentDnsAsisTransport>,
    mut trace: ResidentDnsTraceSummary,
) -> Result<ResidentDnsQueryResult, String> {
    let routing_started = Instant::now();
    let action = select_request_action(plan, request)?;
    trace.set_request_action(&action);
    trace.add_routing_elapsed(routing_started);
    let context = ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT);
    if matches!(action, ResidentDnsRequestAction::Reject) {
        remove_dns_response_cache_for_request(plan, request, context).await?;
        trace.cache = DNS_TRACE_CACHE_BYPASS.to_owned();
        trace.response_routing = DNS_TRACE_ROUTING_REJECT.to_owned();
        let response = build_reject_response(payload, request)?;
        return Ok(trace.finish(response, DNS_TRACE_REASON_REQUEST_REJECTED));
    }
    if let ResidentDnsRequestAction::AsIs = action
        && asis_transport.is_none()
    {
        return Err(
                "dns request routing cannot use \"asis\" for locally bound dns listener; configure an explicit upstream instead"
                    .to_owned(),
            );
    }
    let cache_key = dns_response_cache_key_for_request_action(request, &action, original_dst)?;
    let mut cached_response = Vec::new();
    let cache_started = Instant::now();
    if plan.cache.lookup_for_current_request(
        &cache_key,
        request,
        false,
        false,
        &mut cached_response,
    )? {
        trace.add_cache_elapsed(cache_started);
        trace.cache = DNS_TRACE_CACHE_HIT.to_owned();
        trace.response_routing = DNS_TRACE_ROUTING_CACHE.to_owned();
        return Ok(trace.finish(cached_response, DNS_TRACE_REASON_CACHE_HIT));
    }
    let (mut flight, recovered) = match flight::acquire(plan, &cache_key, request, context).await? {
        flight::Acquired::Response {
            response,
            recovered,
        } => {
            trace.add_cache_elapsed(cache_started);
            trace.cache = if recovered {
                "cancel-recovered-shared"
            } else {
                DNS_TRACE_CACHE_LOCKED_HIT
            }
            .to_owned();
            trace.response_routing = DNS_TRACE_ROUTING_CACHE.to_owned();
            return Ok(trace.finish(
                response,
                if recovered {
                    "resident DNS shared response after leader cancellation recovery"
                } else {
                    DNS_TRACE_REASON_CACHE_LOCKED_HIT
                },
            ));
        }
        flight::Acquired::Leader { permit, recovered } => (permit, recovered),
    };
    trace.add_cache_elapsed(cache_started);
    trace.cache = if recovered {
        "cancel-recovered-miss"
    } else {
        DNS_TRACE_CACHE_MISS
    }
    .to_owned();
    let result = async {
        match action {
            ResidentDnsRequestAction::AsIs => {
                trace.push_asis_attempt();
                let asis_transport = asis_transport.ok_or_else(|| {
                    "asis DNS transport is unavailable for this request".to_owned()
                })?;
                plan.cache.record_upstream_exchange();
                let response = match forward_dns_asis_async(
                    original_dst,
                    payload,
                    plan.mark,
                    asis_transport,
                    &plan.forwarders,
                    context,
                )
                .await
                {
                    Ok(response) => response,
                    Err(error) => {
                        if error.allows_stale_response()
                            && let Some(stale) = plan.cache.stale_response(&cache_key, request)
                        {
                            trace.cache = "stale".to_owned();
                            return Ok(trace.finish(stale, "DNS upstream transport failed"));
                        }
                        return Err(error.to_string());
                    }
                };
                validate_dns_response_for_request(request, &response, true)?;
                let routing_started = Instant::now();
                let response_action = select_response_action_for_upstream(
                    plan,
                    request,
                    &response,
                    DnsRequestOutboundIndex::ASIS,
                )?;
                trace.set_response_action(&response_action);
                trace.add_routing_elapsed(routing_started);
                match response_action {
                    ResidentDnsResponseAction::Accept => {
                        if response[3] & 0x0f == 2
                            && let Some(stale) = plan.cache.stale_response(&cache_key, request)
                        {
                            trace.cache = "stale".to_owned();
                            return Ok(trace.finish(stale, "DNS upstream returned SERVFAIL"));
                        }
                        record_accepted_dns_response_async(plan, &cache_key, &response, context)
                            .await?;
                        trace.response_routing = DNS_TRACE_ROUTING_ACCEPT.to_owned();
                        Ok(trace.finish(response, DNS_TRACE_REASON_ASIS_ACCEPTED))
                    }
                    ResidentDnsResponseAction::Reject => {
                        let response = build_reject_response(payload, request)?;
                        trace.response_routing = DNS_TRACE_ROUTING_REJECT.to_owned();
                        Ok(trace.finish(response, DNS_TRACE_REASON_ASIS_REJECTED))
                    }
                    ResidentDnsResponseAction::Upstream(upstream) => {
                        trace.reroutes += 1;
                        resolve_dns_response_routing_trace(
                            plan, payload, request, upstream, &cache_key, trace, context,
                        )
                        .await
                    }
                }
            }
            ResidentDnsRequestAction::Reject => unreachable!("reject handled before cache lookup"),
            ResidentDnsRequestAction::Upstream(ref upstream) => {
                resolve_dns_response_routing_trace(
                    plan,
                    payload,
                    request,
                    upstream.clone(),
                    &cache_key,
                    trace,
                    context,
                )
                .await
            }
        }
    }
    .await;
    let _ = flight.publish(
        result
            .as_ref()
            .map(|result| result.response.as_slice())
            .map_err(String::as_str),
    );
    result
}

async fn forward_dns_asis_async(
    original_dst: SocketAddr,
    payload: &[u8],
    mark: u32,
    transport: ResidentDnsAsisTransport,
    forwarders: &Arc<ResidentDnsForwarderCache>,
    context: ProxyDnsRequestContext,
) -> Result<Vec<u8>, ResidentDnsTransportError> {
    match transport {
        ResidentDnsAsisTransport::Udp => {
            let forwarder = forwarders
                .asis_udp_forwarder(original_dst, mark)
                .map_err(ResidentDnsTransportError::message)?;
            forwarder.exchange(payload, context).await
        }
        ResidentDnsAsisTransport::Tcp => {
            forward_dns_tcp_asis_async(original_dst, payload, mark, context).await
        }
    }
}
