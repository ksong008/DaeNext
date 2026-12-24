use super::*;
mod group;

use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

tokio::task_local! { static GROUPED: Option<Arc<AtomicBool>>; }

pub(super) fn record_truncation(plan: &ResidentDnsPlan) {
    plan.cache.activity.upstream_truncated.fetch_add(1, Relaxed);
    let _ = GROUPED.try_with(|flag| {
        if let Some(flag) = flag {
            flag.store(true, Relaxed);
        }
    });
}

pub(super) fn in_group() -> bool {
    GROUPED.try_with(|_| ()).is_ok()
}

#[derive(Clone, Copy)]
pub(super) struct Query<'a> {
    pub plan: &'a ResidentDnsPlan,
    pub request: &'a DnsPacketView<'a>,
    pub key: &'a ResidentDnsResponseCacheKey,
    pub original_dst: SocketAddr,
    pub asis_transport: Option<ResidentDnsAsisTransport>,
    pub context: ProxyDnsRequestContext,
}

struct Answer {
    wire: Vec<u8>,
    rejected: bool,
    asis: bool,
}

impl Answer {
    fn eligible(&self) -> bool {
        !self.rejected && self.wire[2] & 2 == 0 && matches!(self.wire[3] & 15, 0 | 3)
    }
}

struct Failure {
    message: String,
    stale: bool,
}

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            stale: false,
        }
    }
}

impl From<ResidentDnsTransportError> for Failure {
    fn from(error: ResidentDnsTransportError) -> Self {
        Self {
            stale: error.allows_stale_response(),
            message: error.to_string(),
        }
    }
}

type Candidate = Result<Answer, Failure>;

impl Query<'_> {
    pub(super) async fn resolve(
        &self,
        action: ResidentDnsRequestAction,
        mut trace: Option<&mut ResidentDnsTraceSummary>,
        refresh: Option<RefreshGuard>,
    ) -> Result<(Vec<u8>, &'static str), String> {
        // flight::acquire rechecks the cache before entering this path.
        let version = self.plan.cache.start(&self.key.base);
        if refresh.is_none() && self.plan.cache.suppressed(self.key) {
            if let Some(response) = self.stale().await {
                return Ok((response, "DNS stale after SERVFAIL"));
            }
            return Ok((
                crate::error_response::build_dns_server_failure_response(self.request.packet())?,
                "DNS SERVFAIL suppressed",
            ));
        }
        let admission = budget::Request::new(
            self.plan.forwarders.resources,
            self.request.packet().len(),
            refresh.is_some(),
        );
        let first = admission.first(self.context.deadline()).await?;
        let result = exchanges::scope(&action, async {
            Ok::<_, String>(match &action {
                ResidentDnsRequestAction::Group(group) => {
                    self.group(group, trace.as_deref_mut(), admission, first)
                        .await
                }
                ResidentDnsRequestAction::Upstream(upstream) => {
                    budget::scoped(
                        Some(first),
                        self.candidate(Some(upstream.clone()), trace.as_deref_mut()),
                    )
                    .await
                }
                ResidentDnsRequestAction::AsIs => {
                    budget::scoped(Some(first), self.candidate(None, trace.as_deref_mut())).await
                }
                ResidentDnsRequestAction::Reject => {
                    return Err("rejected DNS request reached upstream selection".into());
                }
            })
        })
        .await?;
        if refresh.is_some() && !result.as_ref().is_ok_and(Answer::eligible) {
            return Err("DNS prefetch received no usable answer".into());
        }
        if let Ok(answer) = &result
            && !answer.rejected
            && answer.wire[2] & 2 == 0
        {
            if answer.eligible() {
                self.plan.cache.clear_failure(self.key);
            } else if answer.wire[3] & 15 == 2
                && !answer.asis
                && dae_dns::hot_path::validate_candidate_sections(&answer.wire).unwrap_or(false)
            {
                self.plan.cache.suppress(self.key);
            }
        }
        let stale_reason = match &result {
            Err(error) if error.stale => Some("DNS upstream transport failed"),
            Ok(answer) if !answer.rejected && answer.wire[3] & 15 == 2 => {
                Some("DNS upstream returned SERVFAIL")
            }
            _ => None,
        };
        if let Some(reason) = stale_reason
            && let Some(wire) = self.stale().await
        {
            if let Some(t) = trace {
                t.cache = "stale".into();
            }
            return Ok((wire, reason));
        }
        let mut answer = result.map_err(|e| e.message)?;
        if self.plan.max_ttl != 0 && answer.eligible() {
            dae_dns::hot_path::cap_dns_response_ttls(&mut answer.wire, self.plan.max_ttl)
                .map_err(|e| e.to_string())?;
        }
        let len = answer.wire.len();
        let bin = [128, 256, 512, 1232, 4096].partition_point(|&upper| upper < len);
        self.plan.cache.activity.wire_sizes[bin].fetch_add(1, Relaxed);
        self.plan
            .cache
            .activity
            .wire_bytes
            .fetch_add(len as u64, Relaxed);
        if answer.rejected {
            let reason = if answer.asis {
                DNS_TRACE_REASON_ASIS_REJECTED
            } else {
                DNS_TRACE_REASON_UPSTREAM_REJECTED
            };
            return Ok((
                build_reject_response(self.request.packet(), self.request)?,
                reason,
            ));
        }
        // A truncated answer can be relayed, but it never supersedes either
        // a complete cache entry or its route owner.
        if answer.wire[2] & 2 == 0 {
            // This is the only publication site. A losing branch never owns a
            // cache transaction, including when a response rule reroutes it.
            record_accepted_dns_response_async(
                self.plan,
                self.key,
                &answer.wire,
                self.context,
                refresh,
                version,
            )
            .await?;
        }
        let reason = if answer.asis {
            DNS_TRACE_REASON_ASIS_ACCEPTED
        } else {
            DNS_TRACE_REASON_UPSTREAM_ACCEPTED
        };
        Ok((answer.wire, reason))
    }

    async fn stale(&self) -> Option<Vec<u8>> {
        let cache = &self.plan.cache;
        let (entry, mut wire, until) = cache.stale_snapshot(self.key, self.request)?;
        if let Some(routing) = &self.plan.domain_routing
            && !routing
                .restore_stale(
                    Arc::clone(cache),
                    self.key.clone(),
                    Arc::clone(&entry),
                    until,
                    self.context,
                )
                .await
                .ok()?
        {
            return None;
        }
        if !cache.still_stale(self.key, &entry, until) {
            return None;
        }
        let remaining = until - unix_now();
        if remaining <= 0 {
            return None;
        }
        dae_dns::hot_path::render_stale_ttls(&mut wire, remaining as u32).ok()?;
        cache.count_stale();
        Some(wire)
    }

    async fn candidate(
        &self,
        mut upstream: Option<ResidentDnsUpstream>,
        mut trace: Option<&mut ResidentDnsTraceSummary>,
    ) -> Candidate {
        let mut remaining = DNS_RESPONSE_REROUTE_LIMIT;
        loop {
            let _refresh = if budget::background() {
                let index = upstream.as_ref().map_or(u8::MAX, |u| u.index);
                Some(
                    self.plan
                        .prefetch
                        .as_ref()
                        .and_then(|p| p.reserve(index, self.plan.forwarders.resources))
                        .ok_or_else(|| "DNS refresh upstream busy".to_owned())?,
                )
            } else {
                None
            };
            let (mut wire, index, match_id) = if let Some(current) = &upstream {
                if remaining == 0 {
                    return Err(format!("dns.routing.response exceeded reroute limit of {DNS_RESPONSE_REROUTE_LIMIT}").into());
                }
                remaining -= 1;
                if let Some(t) = trace.as_deref_mut() {
                    t.push_upstream_attempt(current);
                }
                self.plan.cache.record_upstream_exchange();
                let ecs = self.plan.views.ecs(self.key.base.view_id);
                let patched = ecs
                    .map(|prefix| crate::edns::ecs_query(self.request, prefix))
                    .transpose()?;
                let wire = forward_dns_to_upstream_async(
                    current,
                    patched.as_deref().unwrap_or(self.request.packet()),
                    self.plan,
                    &self.plan.forwarders,
                    self.context,
                )
                .await?;
                (
                    wire,
                    DnsRequestOutboundIndex(current.index),
                    current.scheme.requires_dns_response_id_match(),
                )
            } else {
                if let Some(t) = trace.as_deref_mut() {
                    t.push_asis_attempt();
                }
                let transport = self.asis_transport.ok_or_else(|| {
                    "asis DNS transport is unavailable for this request".to_owned()
                })?;
                self.plan.cache.record_upstream_exchange();
                exchanges::charge(Some(255), false)?;
                let wire = request::forward_dns_asis_async(
                    self.original_dst,
                    self.request.packet(),
                    self.plan.mark,
                    transport,
                    &self.plan.forwarders,
                    self.context,
                )
                .await?;
                (wire, DnsRequestOutboundIndex::ASIS, true)
            };
            validate_dns_response_for_request(self.request, &wire, match_id)?;
            if let Some(prefix) = self.plan.views.ecs(self.key.base.view_id) {
                crate::edns::finish_ecs(self.request, &mut wire, prefix)?;
            } else if upstream.is_some() && wire[2] & 2 == 0 && self.request.packet()[11] != 0 {
                crate::edns::render_opt(self.request, &mut wire)?;
            }
            if wire[2] & 2 != 0 {
                record_truncation(self.plan);
            }
            if in_group()
                && !dae_dns::hot_path::validate_candidate_sections(&wire)
                    .map_err(|e| format!("invalid DNS candidate sections: {e}"))?
            {
                return Err("DNS upstream returned extended error".to_owned().into());
            }
            let started = Instant::now();
            let action = routing::response_action(self.plan, &self.key.base, &wire, index)?;
            if let Some(t) = trace.as_deref_mut() {
                t.set_response_action(&action);
                t.add_routing_elapsed(started);
            }
            if let ResidentDnsResponseAction::Upstream(next) = action {
                if let Some(t) = trace.as_deref_mut() {
                    t.reroutes += 1;
                }
                upstream = Some(next);
            } else {
                return Ok(Answer {
                    wire,
                    rejected: matches!(action, ResidentDnsResponseAction::Reject),
                    asis: upstream.is_none(),
                });
            }
        }
    }
}

fn failure_priority(result: &Candidate) -> u8 {
    match result {
        Ok(answer) if answer.rejected => 4,
        Ok(answer) if answer.wire[3] & 15 != 2 => 3,
        Err(e) if !e.stale => 2,
        Ok(_) => 1,
        Err(_) => 0,
    }
}
