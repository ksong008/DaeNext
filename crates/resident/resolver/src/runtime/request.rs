use super::*;
use crate::domain_routing::timings::Stage;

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

fn parse_request(payload: &[u8]) -> Result<DnsPacketView<'_>, String> {
    let request =
        DnsPacketView::parse(payload).map_err(|err| format!("parse DNS request: {err}"))?;
    if request.response() {
        return Err("DNS request expected but DNS response received".to_owned());
    }
    if request.question_count() == 0 {
        return Err("DNS request has no question".to_owned());
    }
    Ok(request)
}

async fn handle_resident_dns_bind_trace_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
    udp: bool,
) -> Result<ResidentDnsQueryResult, String> {
    use crate::error_response::{CheckedQuery, check_query};
    let (request, opt) = match check_query(payload)? {
        CheckedQuery::Reply(wire) => return Ok(ResidentDnsTraceSummary::local_reply(plan, wire)),
        CheckedQuery::Query(request, opt) => (request, opt),
    };
    let trace = ResidentDnsTraceSummary::from_request(plan, &request)?;
    let (result, transport_attempts) =
        capture_dns_transport_trace_async(handle_resident_dns_request_without_preference_trace(
            plan,
            original_dst,
            &request,
            None,
            trace,
        ))
        .await;
    let mut result = result?;
    if udp {
        result.response = crate::udp_response::fit_with_edns(&request, opt, result.response)?;
    }
    result.trace.transport_attempts = transport_attempts;
    Ok(result)
}

// Transparent queries retain the original transport and destination, including
// as-is routes and UDP response sizing. Only Trace collects the transport path.
pub(super) async fn trace_transparent(
    plan: &ResidentDnsPlan,
    peer: SocketAddr,
    original_dst: SocketAddr,
    payload: &[u8],
    transport: ResidentDnsAsisTransport,
) -> Result<ResidentDnsQueryResult, String> {
    let request = parse_request(payload)?;
    views::CLIENT
        .scope(peer.ip(), async {
            let trace = ResidentDnsTraceSummary::from_request(plan, &request)?;
            let (result, attempts) = capture_dns_transport_trace_async(
                handle_resident_dns_request_without_preference_trace(
                    plan,
                    original_dst,
                    &request,
                    Some(transport),
                    trace,
                ),
            )
            .await;
            let mut result = result?;
            if transport == ResidentDnsAsisTransport::Udp {
                result.response = crate::udp_response::fit_udp_response(&request, result.response)?;
            }
            result.trace.transport_attempts = attempts;
            Ok(result)
        })
        .await
}

async fn handle_resident_dns_request_async(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    payload: &[u8],
    asis_transport: ResidentDnsAsisTransport,
) -> Result<Vec<u8>, String> {
    let request = parse_request(payload)?;
    let response = handle_resident_dns_request_without_preference(
        plan,
        original_dst,
        &request,
        Some(asis_transport),
    )
    .await?;
    if asis_transport == ResidentDnsAsisTransport::Udp {
        return crate::udp_response::fit_udp_response(&request, response);
    }
    Ok(response)
}

pub(super) fn handle_resident_dns_request_without_preference(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    request: &DnsPacketView<'_>,
    asis_transport: Option<ResidentDnsAsisTransport>,
) -> impl std::future::Future<Output = Result<Vec<u8>, String>> {
    use futures_util::TryFutureExt;
    resolve(plan, original_dst, request, asis_transport, None).map_ok(|(wire, _)| wire)
}

pub(super) async fn handle_resident_dns_request_without_preference_trace(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    request: &DnsPacketView<'_>,
    asis_transport: Option<ResidentDnsAsisTransport>,
    mut trace: ResidentDnsTraceSummary,
) -> Result<ResidentDnsQueryResult, String> {
    let (wire, reason) = resolve(
        plan,
        original_dst,
        request,
        asis_transport,
        Some(&mut trace),
    )
    .await?;
    Ok(trace.finish(wire, reason))
}

// Keep normalization scratch and intermediate keys out of the UDP
// listener future. Only a rewritten packet needs an owned wire buffer.
struct PreparedRequest {
    key: ResidentDnsResponseCacheKey,
    session: Option<ecs::Session>,
    view_ecs: Option<IpPrefix>,
    primary_question: bool,
    wire: Option<Vec<u8>>,
}

fn prepare_request(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    request: &DnsPacketView<'_>,
    base: DnsCacheKey,
    decision: (&ResidentDnsRequestAction, usize),
    has_view: bool,
    started: Instant,
) -> Result<PreparedRequest, String> {
    let (action, rule_index) = decision;
    let terminating = !matches!(action, ResidentDnsRequestAction::AsIs);
    let recursive = request.packet()[2] & 1 != 0;
    // Keep emergency eligibility tied to the original question. A stripped
    // client subnet never becomes permission to use the emergency resolver.
    let policy = plan
        .ecs
        .as_ref()
        .filter(|_| terminating && base.view_id == 0 && base.qclass == 1);
    // Privacy applies before choosing who may generate a replacement.
    // As-is and non-IN traffic never generate one. A view supplies its
    // own prefix, bounded by the same opt-out, family and length rules.
    let (stripped, kept) = match plan.ecs.as_ref() {
        Some(p) if policy.is_some() || p.settings.strip || has_view => {
            let client = crate::edns::inspect_client_subnet(request, p.settings.strip)?;
            if client.1 {
                p.report_client(action, request.packet());
            }
            client
        }
        _ => (None, false),
    };
    let view_ecs = match (plan.views.ecs(base.view_id), stripped.as_ref()) {
        _ if kept => None,
        (Some(prefix), Some(limit)) if prefix.addr().is_ipv6() == limit.v6 => Some(
            IpPrefix::new(prefix.addr(), prefix.bits().min(limit.bits))
                .map_err(|e| e.to_string())?,
        ),
        (prefix, None) => prefix.cloned(),
        _ => None,
    };
    let request = match &stripped {
        Some(client) => &DnsPacketView::parse(&client.wire).map_err(|e| e.to_string())?,
        None => request,
    };
    let normalized = terminating
        .then(|| crate::edns::upstream_query(request, complete(action)))
        .transpose()?
        .flatten();
    let request = match normalized.as_deref() {
        Some(wire) => &DnsPacketView::parse(wire).map_err(|e| e.to_string())?,
        None => request,
    };
    let mut key = response_cache::scoped_key(base, request, action, original_dst);
    let primary_question = terminating && stripped.is_none() && key.base.view_id == 0;
    let session = policy.and_then(|p| {
        p.prepare(
            plan,
            action,
            started,
            &mut key,
            stripped.as_ref(),
            rule_index,
        )
    });
    if stripped.is_some() {
        key.bypass_reuse();
    }
    // Only local cache probes can read a recursive template with RD clear.
    // Rendering still uses the original flags and a miss never enters a flight.
    if terminating && !recursive {
        key = key.recursive_answer();
    }
    Ok(PreparedRequest {
        key,
        session,
        view_ecs,
        primary_question,
        wire: normalized.or_else(|| stripped.map(|client| client.wire)),
    })
}

fn upstream_view<'a>(
    request: &DnsPacketView<'a>,
    wire: Option<&'a [u8]>,
) -> Result<DnsPacketView<'a>, String> {
    match wire {
        Some(data) => DnsPacketView::parse(data).map_err(|err| err.to_string()),
        None => Ok(*request),
    }
}

async fn resolve(
    plan: &ResidentDnsPlan,
    original_dst: SocketAddr,
    request: &DnsPacketView<'_>,
    asis_transport: Option<ResidentDnsAsisTransport>,
    mut trace: Option<&mut ResidentDnsTraceSummary>,
) -> Result<(Vec<u8>, &'static str), String> {
    let mut base = match &trace {
        Some(t) => DnsCacheKey {
            view_id: 0,
            ecs_tag: 0,
            qname: t.qname.clone(),
            qtype: t.qtype,
            qclass: t.qclass,
        },
        None => response_cache::dns_cache_key_for_request(request)?,
    };
    let started = Instant::now();
    let rule = plan.views.select(&base, asis_transport.is_none());
    if let Some(rule) = rule {
        base.view_id = rule.id;
    }
    let (action, rule_index) = match rule.map(|r| &r.action) {
        Some(views::Action::Resolve(action)) => (action, 0),
        Some(_) => (&ResidentDnsRequestAction::Reject, 0),
        None => routing::request_decision(plan, &base)?,
    };
    if let Some(t) = trace.as_deref_mut() {
        t.set_request_action(action);
        t.add_routing_elapsed(started);
    }
    if asis_transport.is_some() && !matches!(action, ResidentDnsRequestAction::AsIs) {
        use crate::error_response::{CheckedQuery, check_sections, header_reply};
        if let Some(reply) = header_reply(request.packet()) {
            return Ok((reply, "local DNS header error"));
        }
        if let CheckedQuery::Reply(reply) = check_sections(*request) {
            return Ok((reply, "local DNS protocol response"));
        }
    }
    let context = ProxyDnsRequestContext::from_timeout(RESIDENT_UDP_RESPONSE_TIMEOUT);
    if let Some(rule) = rule
        && !matches!(&rule.action, views::Action::Resolve(_))
    {
        // Local synthesis can itself publish a route. Do not carry that
        // transaction in every forwarded request's state machine.
        return Box::pin(async move {
            let ips = match &rule.action {
                views::Action::Static(ips) => ips.as_slice(),
                _ => &[],
            };
            let ttl = if plan.max_ttl == 0 {
                60
            } else {
                plan.max_ttl.min(60)
            };
            let answer = views::synthesize(request, base.qtype, ips, ttl)?;
            if answer[6..8] != [0, 0] {
                let key = response_cache::scoped_key(base, request, action, original_dst);
                if let Some((hit, _)) = lookup(plan, &key, request, context).await? {
                    return Ok((hit, "DNS hosts hit"));
                }
                response_cache::publish_local_answer(
                    plan,
                    &key,
                    &answer,
                    context,
                    plan.cache.start(&key.base),
                )
                .await?;
            }
            if let Some(t) = trace {
                t.request_routing = "local".into();
            }
            Ok((answer, "DNS local policy"))
        })
        .await;
    }
    if matches!(action, ResidentDnsRequestAction::Reject) {
        Box::pin(remove_dns_response_cache_for_request(plan, base, context)).await?;
        if let Some(t) = trace {
            t.cache = DNS_TRACE_CACHE_BYPASS.into();
            t.response_routing = DNS_TRACE_ROUTING_REJECT.into();
        }
        return Ok((
            build_reject_response(request.packet(), request)?,
            DNS_TRACE_REASON_REQUEST_REJECTED,
        ));
    }
    if matches!(action, ResidentDnsRequestAction::AsIs) && asis_transport.is_none() {
        return Err(r#"dns request routing cannot use "asis" for locally bound dns listener; configure an explicit upstream instead"#.into());
    }
    let terminating = !matches!(action, ResidentDnsRequestAction::AsIs);
    let recursive = request.packet()[2] & 1 != 0;
    let prepared = prepare_request(
        plan,
        original_dst,
        request,
        base,
        (action, rule_index),
        rule.is_some(),
        started,
    )?;
    let started = Instant::now();
    let udp = listener::udp() || matches!(asis_transport, Some(ResidentDnsAsisTransport::Udp));
    // Count the first reusable lookup once, before any flight recheck or stale rescue.
    let initial = lookup_inner(plan, &prepared.key, request, context, udp).await?;
    let key = &prepared.key;
    let session = &prepared.session;
    let upstream = prepared.wire.as_deref().unwrap_or_else(|| request.packet());
    if key.reusable() {
        plan.cache.record_initial_lookup(initial.is_some());
    }
    if let Some((wire, hit)) = initial {
        if let Some(s) = session {
            s.report_cache(action, upstream, "hit");
        }
        if recursive
            && key.base.view_id == 0
            && session.is_none()
            && key.base.ecs_tag == 0
            && hit.refresh
            && let Some(queue) = &plan.prefetch
            && plan.cache.claim_prefetch(key, &hit.entry)
        {
            queue.enqueue(
                plan,
                key,
                &hit.entry,
                upstream,
                original_dst,
                asis_transport,
            );
        }
        if let Some(t) = trace {
            t.add_cache_elapsed(started);
            DNS_TRACE_CACHE_HIT.clone_into(&mut t.cache);
            DNS_TRACE_ROUTING_CACHE.clone_into(&mut t.response_routing);
        }
        return Ok((wire, DNS_TRACE_REASON_CACHE_HIT));
    }
    if terminating && !recursive {
        let view = upstream_view(request, prepared.wire.as_deref())?;
        let mut reply = build_reject_response(view.packet(), &view)?;
        reply[3] = (reply[3] & 0xf0) | 5;
        return Ok((reply, "nonrecursive DNS cache miss"));
    }
    // Allocate once on a miss, including flight admission in the same
    // allocation as the exchange. A hit never constructs either future.
    Box::pin(async move {
        let PreparedRequest {
            key,
            session,
            view_ecs,
            primary_question,
            wire: upstream,
        } = prepared;

        let request = &upstream_view(request, upstream.as_deref())?;
        let emergency = plan.emergency.as_deref().and_then(|standby| {
            let epoch = standby.epoch()?;
            (primary_question && emergency::eligible(&key.base, request))
                .then_some((standby, epoch))
        });
        let (key, action) = if let Some((standby, epoch)) = emergency {
            if plan.cache.stale_enabled() {
                let primary = response_routing::Query {
                    plan,
                    request,
                    view_ecs: view_ecs.as_ref(),
                    key: &key,
                    original_dst,
                    asis_transport,
                    context,
                };
                if let Some(wire) = primary.stale().await.map_err(|e| e.message)? {
                    return Ok((wire, "retained primary DNS answer"));
                }
            }
            let key = ResidentDnsResponseCacheKey::new(
                DnsCacheKey {
                    view_id: 0,
                    ecs_tag: 0,
                    ..key.base
                },
                ResidentDnsResponseCacheScope::Emergency(epoch),
            )
            .with_request(request);
            (key, &standby.action)
        } else {
            (key, action)
        };
        plan.cache
            .activity
            .misses
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let flight_start = Instant::now();
        let (mut flight, recovered) = match flight::acquire(plan, &key, request, context).await? {
            flight::Acquired::Response {
                response,
                recovered,
            } => {
                if emergency.is_none()
                    && let Some(s) = &session
                {
                    s.report_cache(action, request.packet(), "shared");
                }
                if emergency.is_some_and(|(standby, epoch)| standby.epoch() != Some(epoch)) {
                    return Err("DNS emergency response superseded by recovery".into());
                }
                if let Some(t) = trace {
                    t.add_cache_elapsed(started);
                    t.cache = if recovered {
                        "cancel-recovered-shared"
                    } else {
                        DNS_TRACE_CACHE_LOCKED_HIT
                    }
                    .into();
                    t.response_routing = DNS_TRACE_ROUTING_CACHE.into();
                }
                return Ok((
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
        Stage::FlightAdmission.record(flight_start);
        if let Some(t) = trace.as_deref_mut() {
            t.add_cache_elapsed(started);
            t.cache = if recovered {
                "cancel-recovered-miss"
            } else {
                DNS_TRACE_CACHE_MISS
            }
            .into();
        }
        if emergency.is_some_and(|(standby, epoch)| standby.epoch() != Some(epoch)) {
            return Err("DNS emergency request superseded by recovery".into());
        }
        let query = response_routing::Query {
            plan,
            request,
            view_ecs: view_ecs.as_ref(),
            key: &key,
            original_dst,
            asis_transport,
            context,
        };
        let operation = crate::outcome::FOREGROUND.begin();
        let resolving = Instant::now();
        let resolve = query.resolve(action, trace, None);
        let (result, share) = match session {
            Some(session) if emergency.is_none() => {
                Box::pin(
                    ecs::ACTIVE.scope(session, async move { (resolve.await, ecs::publishable()) }),
                )
                .await
            }
            _ => (resolve.await, true),
        };
        Stage::Resolution.record(resolving);
        operation.finish(&result, |v| v.kind);
        let result = result.map(|r| (r.wire, r.reason)).map_err(|e| e.message);
        // A changed prefix cannot be shared with followers of the old flight.
        // Dropping the permit lets them re-elect a leader.
        if share {
            let _ = flight.publish(
                result
                    .as_ref()
                    .map(|(wire, _)| wire.as_slice())
                    .map_err(String::as_str),
            );
        }
        result
    })
    .await
}

fn complete(action: &ResidentDnsRequestAction) -> bool {
    match action {
        ResidentDnsRequestAction::Upstream(u) => u.scheme != ResidentDnsUpstreamScheme::Udp,
        ResidentDnsRequestAction::Group(g) => g
            .members
            .iter()
            .all(|u| u.scheme != ResidentDnsUpstreamScheme::Udp),
        _ => false,
    }
}

pub(super) async fn lookup(
    plan: &ResidentDnsPlan,
    key: &ResidentDnsResponseCacheKey,
    request: &DnsPacketView<'_>,
    context: ProxyDnsRequestContext,
) -> Result<Option<(Vec<u8>, crate::cache::CacheHit)>, String> {
    lookup_inner(plan, key, request, context, false).await
}

async fn lookup_inner(
    plan: &ResidentDnsPlan,
    key: &ResidentDnsResponseCacheKey,
    request: &DnsPacketView<'_>,
    context: ProxyDnsRequestContext,
    udp: bool,
) -> Result<Option<(Vec<u8>, crate::cache::CacheHit)>, String> {
    let mut wire = listener::buffer();
    let Some(hit) = plan
        .cache
        .lookup_for_current_request(key, request, false, udp, &mut wire)?
    else {
        plan.recycle_udp_response(wire);
        return Ok(None);
    };
    if let Some(routing) = &plan.domain_routing
        && !hit.entry.ips.is_empty()
        && hit.owner_epoch != routing.owner_epoch()
        && !Box::pin(routing.ensure_cached_route(&plan.cache, key, &hit.entry, context)).await?
    {
        return Ok(None);
    }
    Ok(Some((wire, hit)))
}

pub(super) async fn forward_dns_asis_async(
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
