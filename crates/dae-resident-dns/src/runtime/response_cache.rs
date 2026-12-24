use super::*;
use crate::cache::DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES as WIRE_LIMIT;
use std::sync::atomic::Ordering;

pub(super) fn plan_dns_response_cache(
    plan: &ResidentDnsPlan,
    now: i64,
    response: &[u8],
) -> Result<Option<DnsResponseCachePlan>, String> {
    let fixed_domain_ttl = fixed_domain_ttl_for_response(plan, response)?;
    dae_dns::hot_path::build_bounded_response_cache_plan(
        now,
        response,
        fixed_domain_ttl,
        plan.cache_ttl,
        WIRE_LIMIT,
    )
    .map_err(|error| format!("build resident DNS response cache plan: {error}"))
}

pub(super) async fn record_accepted_dns_response_async(
    plan: &ResidentDnsPlan,
    cache_key: &ResidentDnsResponseCacheKey,
    response: &[u8],
    context: ProxyDnsRequestContext,
    refresh: Option<RefreshGuard>,
) -> Result<(), String> {
    let now_unix = unix_now();
    let Some(cache_plan) = plan_dns_response_cache(plan, now_unix, response)? else {
        if refresh.is_some() {
            return Err("DNS prefetch response is not cacheable".into());
        }
        if plan.cache.stale_enabled() && response[3] & 0x0f != 2 {
            plan.cache.discard_response(cache_key);
        }
        return Ok(());
    };
    let oversized = response.len() > WIRE_LIMIT;
    if oversized {
        plan.cache
            .activity
            .oversized
            .fetch_add(1, Ordering::Relaxed);
    }
    if refresh.as_ref().is_some_and(|guard| {
        !guard.current() || oversized || cache_plan.entry.deadline_unix <= now_unix
    }) {
        return Err("DNS prefetch superseded or unusable".into());
    }
    let cache = Arc::clone(&plan.cache);
    let key = cache_key.with_base(cache_plan.key.clone());
    let routed = plan.domain_routing.is_some();
    let publish = move |accepted: DnsResponseCachePlan| {
        if routed {
            cache.discard_conflicting_answers(&accepted.key, &accepted.entry);
        }
        if oversized {
            if cache.stale_enabled() {
                cache.discard_response(&key)
            }
            return Ok(());
        }
        cache.insert_response(now_unix, key, accepted.entry)
    };
    if let Some(routing) = &plan.domain_routing {
        if !routing
            .record_accepted_response_async(cache_plan, context, refresh, publish)
            .await?
        {
            plan.cache
                .activity
                .route_write_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        Ok(())
    } else {
        publish(cache_plan)
    }
}

pub(super) async fn remove_dns_response_cache_for_request(
    plan: &ResidentDnsPlan,
    key: DnsCacheKey,
    context: ProxyDnsRequestContext,
) -> Result<(), String> {
    if let Some(domain_routing) = plan.domain_routing.as_ref() {
        let cache = Arc::clone(&plan.cache);
        let remove_key = key.clone();
        domain_routing
            .remove_key_async(key, context, move || {
                cache.discard_base_key(&remove_key).map(|_| ())
            })
            .await?;
    } else {
        plan.cache.discard_base_key(&key)?;
    }
    Ok(())
}

fn fixed_domain_ttl_for_response(
    plan: &ResidentDnsPlan,
    response: &[u8],
) -> Result<Option<i64>, String> {
    if plan.fixed_domain_ttl.is_empty() {
        return Ok(None);
    }
    let response = DnsPacketView::parse(response)
        .map_err(|err| format!("parse DNS response for fixed TTL: {err}"))?;
    let Some(question) = response.questions().next() else {
        return Ok(None);
    };
    let qname = question
        .qname_to_canonical_string()
        .map_err(|err| format!("read DNS response qname for fixed TTL: {err}"))?;
    Ok(plan
        .fixed_domain_ttl
        .get(&canonical_fixed_ttl_domain(&qname))
        .copied())
}

pub fn dns_cache_key_for_request(request: &DnsPacketView<'_>) -> Result<DnsCacheKey, String> {
    let question = request
        .questions()
        .next()
        .ok_or_else(|| "DNS request has no question".to_owned())?;
    let qname = question
        .qname_to_canonical_string()
        .map_err(|err| format!("read DNS request qname for cache key: {err}"))?;
    // The packet reader already returned a canonical name; retain its allocation.
    Ok(DnsCacheKey {
        qname,
        qtype: question.qtype(),
        qclass: question.qclass(),
    })
}

#[cfg(test)]
pub(super) fn dns_response_cache_key_for_request_action(
    request: &DnsPacketView<'_>,
    action: &ResidentDnsRequestAction,
    original_dst: SocketAddr,
) -> Result<ResidentDnsResponseCacheKey, String> {
    Ok(scoped_key(
        dns_cache_key_for_request(request)?,
        request,
        action,
        original_dst,
    ))
}

pub(super) fn scoped_key(
    base: DnsCacheKey,
    request: &DnsPacketView<'_>,
    action: &ResidentDnsRequestAction,
    original_dst: SocketAddr,
) -> ResidentDnsResponseCacheKey {
    let scope = match action {
        ResidentDnsRequestAction::AsIs => ResidentDnsResponseCacheScope::AsIs { original_dst },
        ResidentDnsRequestAction::Reject => ResidentDnsResponseCacheScope::Reject,
        ResidentDnsRequestAction::Group(group) => group.scope.clone(),
        ResidentDnsRequestAction::Upstream(upstream) => upstream_scope(upstream),
    };
    ResidentDnsResponseCacheKey::new(base, scope).with_request(request)
}

pub(super) fn upstream_scope(upstream: &ResidentDnsUpstream) -> ResidentDnsResponseCacheScope {
    ResidentDnsResponseCacheScope::Upstream {
        index: upstream.index,
        scheme: upstream.scheme.as_str(),
        authority: Arc::clone(&upstream.target.authority),
        path: Arc::clone(&upstream.path),
    }
}

pub(super) fn dns_response_has_any_ip(response: &[u8]) -> Result<bool, String> {
    let response = DnsPacketView::parse(response)
        .map_err(|err| format!("parse DNS response answers: {err}"))?;
    for answer in response.answers() {
        let answer = answer.map_err(|err| format!("read DNS response answer: {err}"))?;
        if answer.ip().is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(any(test, feature = "test-support"))]
#[path = "../../tests/support/runtime/response_cache/helpers.rs"]
mod test_support;
#[cfg(any(test, feature = "test-support"))]
pub use self::test_support::record_accepted_dns_response;
