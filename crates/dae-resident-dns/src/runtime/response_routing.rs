use super::*;
use std::sync::atomic::Ordering;

tokio::task_local! { static GROUPED: (); }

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
        let result = match action {
            ResidentDnsRequestAction::Group(group) => {
                self.group(&group, trace.as_deref_mut()).await
            }
            ResidentDnsRequestAction::Upstream(upstream) => {
                self.candidate(Some(upstream), trace.as_deref_mut()).await
            }
            ResidentDnsRequestAction::AsIs => self.candidate(None, trace.as_deref_mut()).await,
            ResidentDnsRequestAction::Reject => {
                return Err("rejected DNS request reached upstream selection".into());
            }
        };
        if refresh.is_some() && !result.as_ref().is_ok_and(Answer::eligible) {
            return Err("DNS prefetch received no usable answer".into());
        }
        let stale_reason = match &result {
            Err(error) if error.stale => Some("DNS upstream transport failed"),
            Ok(answer) if !answer.rejected && answer.wire[3] & 15 == 2 => {
                Some("DNS upstream returned SERVFAIL")
            }
            _ => None,
        };
        if let Some(reason) = stale_reason
            && let Some(wire) = self.plan.cache.stale_response(self.key, self.request)
        {
            if let Some(t) = trace {
                t.cache = "stale".into();
            }
            return Ok((wire, reason));
        }
        let answer = result.map_err(|e| e.message)?;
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
        // This is the only publication site. A losing branch never owns a
        // cache transaction, including when a response rule reroutes it.
        record_accepted_dns_response_async(
            self.plan,
            self.key,
            &answer.wire,
            self.context,
            refresh,
        )
        .await?;
        let reason = if answer.asis {
            DNS_TRACE_REASON_ASIS_ACCEPTED
        } else {
            DNS_TRACE_REASON_UPSTREAM_ACCEPTED
        };
        Ok((answer.wire, reason))
    }

    async fn candidate(
        &self,
        mut upstream: Option<ResidentDnsUpstream>,
        mut trace: Option<&mut ResidentDnsTraceSummary>,
    ) -> Candidate {
        let mut remaining = DNS_RESPONSE_REROUTE_LIMIT;
        loop {
            let (wire, index, match_id) = if let Some(current) = &upstream {
                if remaining == 0 {
                    return Err(format!("dns.routing.response exceeded reroute limit of {DNS_RESPONSE_REROUTE_LIMIT}").into());
                }
                remaining -= 1;
                if let Some(t) = trace.as_deref_mut() {
                    t.push_upstream_attempt(current);
                }
                self.plan.cache.record_upstream_exchange();
                let wire = forward_dns_to_upstream_async(
                    current,
                    self.request.packet(),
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

    async fn group(
        &self,
        group: &upstream_model::ResidentDnsUpstreamGroup,
        trace: Option<&mut ResidentDnsTraceSummary>,
    ) -> Candidate {
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let stats = &self.plan.cache.activity;
        stats.races.fetch_add(1, Ordering::Relaxed);
        let width = self.plan.forwarders.resources.upstream_group_width();
        let mut running = FuturesUnordered::new();
        let mut pending = group.members.iter().enumerate().peekable();
        let mut fallback: Option<(Candidate, Option<ResidentDnsTraceSummary>)> = None;
        let mut launch = true;
        let mut next_start = time::Instant::now();
        loop {
            while launch
                && running.len() < width
                && let Some((i, upstream)) = pending.next()
            {
                // Reserve time for later candidates even if the first batch
                // never replies. All waves share the caller's original deadline.
                let waves = (group.members.len() - i).div_ceil(width) as u32;
                let now = time::Instant::now();
                let remaining = self.context.deadline().saturating_duration_since(now);
                let context = ProxyDnsRequestContext::from_deadline(now + remaining / waves);
                let branch = Self { context, ..*self };
                let mut summary = trace.as_deref().cloned();
                running.push(GROUPED.scope((), async move {
                    if i != 0 {
                        stats.secondary_started.fetch_add(1, Ordering::Relaxed);
                    }
                    let result = branch
                        .candidate(Some(upstream.clone()), summary.as_mut())
                        .await;
                    (i, result, summary)
                }));
                launch = !group.staggered;
                next_start = now + std::time::Duration::from_millis(75);
            }
            let Some((index, result, summary)) = (tokio::select! {
                biased;
                done=running.next()=>done,
                _=time::sleep_until(next_start), if !launch && running.len()<width && pending.peek().is_some()=> {
                    launch=true;
                    continue;
                }
            }) else {
                break;
            };
            if result.as_ref().is_ok_and(Answer::eligible) {
                if index != 0 {
                    stats.secondary_wins.fetch_add(1, Ordering::Relaxed);
                }
                fallback = Some((result, summary));
                break;
            }
            // Prefer an explicit policy rejection over an error response. A
            // non-retryable failure prevents stale fallback on transport loss.
            if fallback
                .as_ref()
                .is_none_or(|(old, _)| failure_priority(&result) > failure_priority(old))
            {
                fallback = Some((result, summary));
            }
            launch = true;
            if pending.peek().is_none() && running.is_empty() {
                break;
            }
        }
        let (result, summary) = fallback.ok_or_else(|| "empty DNS upstream group".to_owned())?;
        if let Some(t) = trace
            && let Some(winner) = summary
        {
            *t = winner;
        }
        result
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
