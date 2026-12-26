use super::*;

pub fn record_accepted_dns_response(
    plan: &ResidentDnsPlan,
    cache_key: &ResidentDnsResponseCacheKey,
    response: &[u8],
) -> Result<(), String> {
    let now_unix = unix_now();
    let Some(cache_plan) = plan_dns_response_cache(plan, now_unix, response)? else {
        return Ok(());
    };
    if response.len() > WIRE_LIMIT {
        if let Some(routing) = &plan.domain_routing {
            routing.record_accepted_response(&cache_plan)?;
        }
        return Ok(());
    }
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
