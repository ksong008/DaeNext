use super::*;

pub(super) fn plan_dns_response_cache(
    plan: &ResidentDnsPlan,
    now: i64,
    response: &[u8],
) -> Result<Option<DnsResponseCachePlan>, String> {
    let fixed_domain_ttl = fixed_domain_ttl_for_response(plan, response)?;
    build_response_cache_plan_with_ttl(now, response, fixed_domain_ttl, plan.cache_ttl)
        .map_err(|error| format!("build resident DNS response cache plan: {error}"))
}

#[cfg(any(test, feature = "test-support"))]
pub fn record_accepted_dns_response(
    plan: &ResidentDnsPlan,
    cache_key: &ResidentDnsResponseCacheKey,
    response: &[u8],
) -> Result<(), String> {
    let now_unix = unix_now();
    let Some(cache_plan) = plan_dns_response_cache(plan, now_unix, response)? else {
        return Ok(());
    };
    if let Some(domain_routing) = plan.domain_routing.as_ref() {
        domain_routing.record_accepted_response_with(&cache_plan, || {
            plan.cache.insert_response(
                now_unix,
                cache_key.with_base(cache_plan.key.clone()),
                cache_plan.entry.clone(),
            )
        })
    } else {
        plan.cache.insert_response(
            now_unix,
            cache_key.with_base(cache_plan.key),
            cache_plan.entry,
        )
    }
}

pub(super) async fn record_accepted_dns_response_async(
    plan: &ResidentDnsPlan,
    cache_key: &ResidentDnsResponseCacheKey,
    response: &[u8],
    context: ProxyDnsRequestContext,
) -> Result<(), String> {
    let now_unix = unix_now();
    let Some(cache_plan) = plan_dns_response_cache(plan, now_unix, response)? else {
        if plan.cache.stale_enabled() && response[3] & 0x0f != 2 {
            plan.cache.discard_response(cache_key);
        }
        return Ok(());
    };
    if let Some(domain_routing) = plan.domain_routing.as_ref() {
        let cache = Arc::clone(&plan.cache);
        let key = cache_key.with_base(cache_plan.key.clone());
        let entry = cache_plan.entry.clone();
        domain_routing
            .record_accepted_response_async(cache_plan, context, move || {
                cache.insert_response(now_unix, key, entry)
            })
            .await
    } else {
        plan.cache.insert_response(
            now_unix,
            cache_key.with_base(cache_plan.key),
            cache_plan.entry,
        )
    }
}

pub(super) async fn remove_dns_response_cache_for_request(
    plan: &ResidentDnsPlan,
    request: &DnsPacketView<'_>,
    context: ProxyDnsRequestContext,
) -> Result<(), String> {
    let key = dns_cache_key_for_request(request)?;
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

pub(super) fn dns_response_cache_key_for_request_action(
    request: &DnsPacketView<'_>,
    action: &ResidentDnsRequestAction,
    original_dst: SocketAddr,
) -> Result<ResidentDnsResponseCacheKey, String> {
    let base = dns_cache_key_for_request(request)?;
    let scope = match action {
        ResidentDnsRequestAction::AsIs => ResidentDnsResponseCacheScope::AsIs { original_dst },
        ResidentDnsRequestAction::Reject => ResidentDnsResponseCacheScope::Reject,
        ResidentDnsRequestAction::Upstream(upstream) => ResidentDnsResponseCacheScope::Upstream {
            index: upstream.index,
            scheme: upstream.scheme.as_str(),
            authority: Arc::clone(&upstream.target.authority),
            path: Arc::clone(&upstream.path),
        },
    };
    Ok(ResidentDnsResponseCacheKey::new(base, scope).with_request(request))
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
