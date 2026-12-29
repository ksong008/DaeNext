use super::*;
use crate::cache::DNS_RUNTIME_CACHE_MAX_PACKED_RESPONSE_BYTES as WIRE_LIMIT;
use crate::domain_routing::timings::Stage;
use crate::outcome::{self, Kind};
use std::sync::atomic::Ordering;

#[cfg(any(test, feature = "test-support"))]
pub(super) fn plan_dns_response_cache(
    plan: &ResidentDnsPlan,
    now: i64,
    response: &[u8],
) -> Result<Option<DnsResponseCachePlan>, String> {
    let fixed_domain_ttl = fixed_domain_ttl_for_response(plan, response)?;
    dns::hot_path::build_bounded_response_cache_plan(
        now,
        response,
        fixed_domain_ttl,
        plan.cache_ttl,
        WIRE_LIMIT,
    )
    .map_err(|error| format!("build resident DNS response cache plan: {error}"))
}

pub(super) async fn publish_local_answer(
    plan: &ResidentDnsPlan,
    key: &ResidentDnsResponseCacheKey,
    answer: &[u8],
    context: ProxyDnsRequestContext,
    version: crate::cache::Publication,
) -> Result<(), String> {
    // A static view synthesizes the same addresses for every request in this
    // generation. A newer publication owns the cache and route, but this
    // caller must still return its own transaction ID and EDNS response.
    match record_accepted_dns_response_async(plan, key, answer, context, None, version).await {
        Ok(_) => Ok(()),
        Err(error) if error.kind == Kind::Superseded => Ok(()),
        Err(error) => Err(error.message),
    }
}

pub(super) async fn record_accepted_dns_response_async(
    plan: &ResidentDnsPlan,
    cache_key: &ResidentDnsResponseCacheKey,
    response: &[u8],
    context: ProxyDnsRequestContext,
    refresh: Option<RefreshGuard>,
    version: crate::cache::Publication,
) -> outcome::Result<Option<Kind>> {
    use dns::hot_path::RouteDisposition;
    let analyzing = Instant::now();
    let now = unix_now();
    let mut action = RouteDisposition::Keep;
    // Emergency wire TTLs are already capped. A fixed TTL or cache_ttl
    // override must not extend the lifetime of the answer or route.
    let (fixed, cache_ttl) = if cache_key.emergency_epoch().is_some() {
        (None, 0)
    } else {
        (
            fixed_domain_ttl_for_response(plan, response)?,
            plan.cache_ttl,
        )
    };
    let parsed =
        dns::hot_path::analyze_response(now, response, fixed, cache_ttl, WIRE_LIMIT, &mut action)
            .map_err(|e| Kind::Protocol.error(format!("analyze DNS response: {e}")))?;
    Stage::Analyze.record(analyzing);
    let mut parsed = parsed;
    if plan.max_ttl != 0
        && let Some(p) = &mut parsed
    {
        let deadline = now.saturating_add(i64::from(plan.max_ttl));
        p.entry.deadline_unix = p.entry.deadline_unix.min(deadline);
        p.entry.original_deadline_unix = p.entry.original_deadline_unix.min(deadline);
    }
    if action == RouteDisposition::Keep {
        return if refresh.is_some() {
            Err(Kind::Other.error("DNS refresh yielded no usable answer"))
        } else {
            Ok(None)
        };
    }
    let classified =
        (action == RouteDisposition::ClearType && response[3] & 15 == 0).then_some(Kind::NoData);
    let oversized = response.len() > WIRE_LIMIT;
    if oversized {
        plan.cache
            .activity
            .oversized
            .fetch_add(1, Ordering::Relaxed);
    }
    let can_store = !oversized
        && parsed
            .as_ref()
            .is_some_and(|p| p.min_ttl != 0 && p.entry.deadline_unix > now);
    if refresh.as_ref().is_some_and(|g| !g.current() || !can_store) {
        return Err(Kind::Superseded.error("DNS prefetch superseded or unusable"));
    }
    let whole = action == RouteDisposition::ClearName;
    let mut accepted = parsed.unwrap_or_else(|| DnsResponseCachePlan {
        key: cache_key.base.clone(),
        entry: dns::DnsCacheEntry::new(now, now),
        min_ttl: 0,
        answer_count: 0,
        ip_count: 0,
        client_ttl_zeroed: false,
    });
    if !can_store
        && accepted.entry.aliases.is_none()
        && response[6..8] != [0, 0]
        && action == RouteDisposition::ClearType
    {
        accepted.entry.aliases =
            dns::hot_path::uncached_alias_path(response, &cache_key.base.qname)
                .map_err(|e| Kind::Protocol.error(e.to_string()))?;
    }
    accepted.key.ecs_tag = cache_key.base.ecs_tag;
    if cache_key.base.view_id != 0 || cache_key.base.ecs_tag != 0 {
        accepted.key.view_id = cache_key.base.view_id;
        accepted.entry.route_owner_key = accepted.key.to_string();
    }
    if accepted.min_ttl == 0 {
        accepted.entry.original_deadline_unix = now;
    }
    let prepared = can_store.then(|| {
        plan.cache.prepare_response(
            now,
            cache_key.with_base(accepted.key.clone()),
            &accepted.entry,
        )
    });
    let cache = Arc::clone(&plan.cache);
    let publish = move |p: DnsResponseCachePlan| {
        if whole {
            for qtype in [1, 28, 64, 65] {
                if p.key.qtype != qtype {
                    cache.discard_base_key(&DnsCacheKey {
                        qtype,
                        ..p.key.clone()
                    })?;
                }
            }
        }
        if let Some(prepared) = prepared {
            cache.publish_prepared(now, prepared, p.entry)
        } else {
            cache.discard_base_key(&p.key)?;
            Ok(())
        }
    };
    if let Some(routing) = &plan.domain_routing {
        let background = refresh.is_some();
        let change = crate::domain_routing::Change {
            whole,
            source: accepted
                .entry
                .hint_targets
                .as_ref()
                .map(|_| cache_key.clone()),
            negative: action != RouteDisposition::Replace,
            nx: response[3] & 15 == 3,
            version,
            refresh,
            cache: Arc::clone(&plan.cache),
        };
        if !routing
            .record_accepted_response_async(accepted, context, Some(change), publish)
            .await?
        {
            plan.cache
                .activity
                .route_write_failures
                .fetch_add(1, Ordering::Relaxed);
            if background {
                return Err(Kind::Projection.error("DNS refresh could not synchronize routes"));
            }
            return Ok(Some(Kind::Projection));
        }
        Ok(classified)
    } else {
        version.commit(whole, || {
            if refresh.is_some_and(|g| !g.current()) {
                return Err(Kind::Superseded.error("DNS refresh lost ownership"));
            }
            publish(accepted)?;
            Ok(classified)
        })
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
        view_id: 0,
        ecs_tag: 0,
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
