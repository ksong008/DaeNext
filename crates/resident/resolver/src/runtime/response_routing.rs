use super::*;
use crate::domain_routing::timings::Stage;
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
    pub view_ecs: Option<&'a IpPrefix>,
    pub original_dst: SocketAddr,
    pub asis_transport: Option<ResidentDnsAsisTransport>,
    pub context: ProxyDnsRequestContext,
}

struct Answer {
    wire: Vec<u8>,
    rejected: bool,
    asis: bool,
    scope_reusable: bool,
}

impl Answer {
    fn kind(&self) -> Kind {
        if self.rejected {
            return Kind::Rejected;
        }
        if self.wire[2] & 2 != 0 {
            return Kind::Truncated;
        }
        match self.wire[3] & 15 {
            0 => Kind::Answer,
            2 => Kind::ServFail,
            3 => Kind::NxDomain,
            5 => Kind::Refused,
            _ => Kind::Other,
        }
    }

    fn eligible(&self) -> bool {
        !self.rejected && usable_response(&self.wire)
    }
}

fn usable_response(wire: &[u8]) -> bool {
    wire[2] & 2 == 0 && matches!(wire[3] & 15, 0 | 3)
}

use crate::outcome::{self, Failure, Kind};

pub(super) struct Resolution {
    pub wire: Vec<u8>,
    pub reason: &'static str,
    pub kind: Kind,
}

use upstream_model::ResidentDnsUpstreamGroup;

// A redirect is a decision, never a provisional wire answer. Only the
// logical query may start another stage, after the old race is dropped.
enum Decision<'a> {
    Final(Answer),
    Redirect {
        group: &'a ResidentDnsUpstreamGroup,
        remaining: usize,
        usable: bool,
    },
}
type Candidate<'a> = Result<Decision<'a>, Failure>;

impl<'a> Query<'a> {
    pub(super) async fn resolve(
        &self,
        action: &ResidentDnsRequestAction,
        mut trace: Option<&mut ResidentDnsTraceSummary>,
        refresh: Option<RefreshGuard>,
    ) -> outcome::Result<Resolution> {
        // flight::acquire rechecks the cache before entering this path.
        let version = self.plan.cache.start(&self.key.base);
        if refresh.is_none() && self.plan.cache.suppressed(self.key) {
            if let Some(wire) = self.stale().await? {
                return Ok(Resolution {
                    wire,
                    reason: "DNS stale after SERVFAIL",
                    kind: Kind::Stale,
                });
            }
            return Ok(Resolution {
                wire: crate::error_response::build_dns_server_failure_response(
                    self.request.packet(),
                )?,
                reason: "DNS SERVFAIL suppressed",
                kind: Kind::Suppressed,
            });
        }
        let admitting = Instant::now();
        let admission = budget::Request::new(
            self.plan.forwarders.resources,
            self.request.packet().len(),
            refresh.is_some(),
        );
        let first = admission.first(self.context.deadline()).await;
        Stage::LeaderAdmission.record(admitting);
        let first = first.map_err(|e| Kind::Capacity.error(e))?;
        let result = exchanges::scope(
            action,
            self.follow_policy(action, trace.as_deref_mut(), admission, first),
        )
        .await;
        let epoch = self.key.emergency_epoch();
        let _commit = if let Some(standby) = self.plan.emergency.as_deref() {
            if let Some(epoch) = epoch {
                Some(standby.begin_response_commit(epoch).await.ok_or_else(|| {
                    Kind::Superseded.error("primary DNS recovered during emergency exchange")
                })?)
            } else {
                if refresh.is_none()
                    && (self.key.base.view_id == 0 || ecs::managed(self.key.base.view_id))
                    && !matches!(
                        action,
                        ResidentDnsRequestAction::AsIs | ResidentDnsRequestAction::Reject
                    )
                {
                    match &result {
                        Ok(a) if a.eligible() => standby.recovered().await,
                        // An ambiguous transport error can request a check,
                        // but is never proof of outage in the monitor itself.
                        Err(e) if e.stale || e.kind == Kind::Network => standby.failed(),
                        Ok(a)
                            if a.kind() == Kind::ServFail
                                && dns::hot_path::validate_candidate_sections(&a.wire)
                                    .unwrap_or(false) =>
                        {
                            standby.failed()
                        }
                        _ => {}
                    }
                }
                None
            }
        } else {
            None
        };
        if refresh.is_some()
            && let Ok(answer) = &result
            && !answer.eligible()
        {
            return Err(answer
                .kind()
                .error("DNS prefetch received no usable answer"));
        }
        if let Ok(answer) = &result
            && !answer.rejected
            && answer.wire[2] & 2 == 0
        {
            if answer.eligible() {
                self.plan.cache.clear_failure(self.key);
            } else if answer.wire[3] & 15 == 2
                && !answer.asis
                && dns::hot_path::validate_candidate_sections(&answer.wire).unwrap_or(false)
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
        if refresh.is_none()
            && let Some(reason) = stale_reason
            && let Some(wire) = self.stale().await?
        {
            if let Some(t) = trace {
                t.cache = "stale".into();
            }
            return Ok(Resolution {
                wire,
                reason,
                kind: Kind::Stale,
            });
        }
        let mut answer = result?;
        let mut kind = answer.kind();
        let cap = match (epoch, self.plan.max_ttl) {
            (Some(_), 0) => emergency::TTL,
            (Some(_), max) => max.min(emergency::TTL),
            (_, max) => max,
        };
        if cap != 0 && answer.eligible() {
            dns::hot_path::cap_dns_response_ttls(&mut answer.wire, cap)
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
            return Ok(Resolution {
                wire: build_reject_response(self.request.packet(), self.request)?,
                reason,
                kind,
            });
        }
        // A truncated answer can be relayed, but it never supersedes either
        // a complete cache entry or its route owner.
        if answer.wire[2] & 2 == 0 && ecs::cacheable() {
            // This is the only publication site. A losing branch never owns a
            // cache transaction, including when a response rule reroutes it.
            // A more specific scope cannot be stored under a broader key.
            // Still process the validated addresses for domain routing.
            let mut uncached;
            let key = if answer.scope_reusable {
                self.key
            } else {
                uncached = self.key.clone();
                uncached.bypass_reuse();
                &uncached
            };
            if let Some(classified) = record_accepted_dns_response_async(
                self.plan,
                key,
                &answer.wire,
                self.context,
                refresh,
                version,
            )
            .await?
            {
                kind = classified;
            }
        }
        let reason = if epoch.is_some() {
            "emergency DNS resolver"
        } else if answer.asis {
            DNS_TRACE_REASON_ASIS_ACCEPTED
        } else {
            DNS_TRACE_REASON_UPSTREAM_ACCEPTED
        };
        Ok(Resolution {
            wire: answer.wire,
            reason,
            kind,
        })
    }

    async fn follow_policy(
        &self,
        action: &ResidentDnsRequestAction,
        mut trace: Option<&mut ResidentDnsTraceSummary>,
        admission: budget::Request,
        mut first: Arc<budget::Lease>,
    ) -> outcome::Result<Answer> {
        let mut remaining = DNS_RESPONSE_REROUTE_LIMIT;
        let mut seen = [None; DNS_RESPONSE_REROUTE_LIMIT];
        let mut redirected = false;
        let mut group = match action {
            ResidentDnsRequestAction::Group(g) => Some(g.as_ref()),
            ResidentDnsRequestAction::Reject => {
                return Err(Kind::Policy.error("rejected DNS request reached upstream selection"));
            }
            _ => None,
        };
        loop {
            let step = if let Some(current) = group {
                // A stage always consumes at least one exchange per branch.
                // Compare scopes, not pointers: request/default groups can
                // have distinct allocations for the same configuration.
                if remaining == 0 || seen.contains(&Some(&current.scope)) {
                    return Err(Kind::Policy.error("DNS response group reroute cycle or limit"));
                }
                if redirected {
                    exchanges::enter_group(current)?;
                }
                seen[remaining - 1] = Some(&current.scope);
                self.group(current, trace.as_deref_mut(), admission, first, remaining)
                    .await?
            } else {
                let source = match action {
                    ResidentDnsRequestAction::Upstream(u) => Some(u),
                    _ => None,
                };
                budget::scoped(
                    Some(first),
                    self.candidate(source, trace.as_deref_mut(), remaining),
                )
                .await?
            };
            match step {
                Decision::Final(answer) => return Ok(answer),
                Decision::Redirect {
                    group: target,
                    remaining: left,
                    ..
                } => {
                    if let Some(t) = trace.as_deref_mut() {
                        t.reroutes += 1;
                    }
                    remaining = left;
                    group = Some(target);
                    redirected = true;
                    // Do not wait on admission while holding the previous
                    // stage's permits. Its transport may still own a clone.
                    let deadline = self.context.deadline();
                    if time::Instant::now() >= deadline {
                        return Err(Kind::Deadline.error("DNS response group deadline expired"));
                    }
                    first = admission
                        .first(deadline)
                        .await
                        .map_err(|e| Kind::Capacity.error(e))?;
                }
            }
        }
    }

    pub(super) async fn stale(&self) -> outcome::Result<Option<Vec<u8>>> {
        let cache = &self.plan.cache;
        let Some((entry, mut wire, until)) = cache.stale_snapshot(self.key, self.request) else {
            return Ok(None);
        };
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
                .map_err(|e| Kind::Projection.error(e))?
        {
            return Ok(None);
        }
        if !cache.still_stale(self.key, &entry, until) {
            return Ok(None);
        }
        let remaining = until - unix_now();
        if remaining <= 0 {
            return Ok(None);
        }
        dns::hot_path::render_stale_ttls(&mut wire, remaining as u32)
            .map_err(|e| Kind::Protocol.error(e.to_string()))?;
        cache.count_stale();
        Ok(Some(wire))
    }

    async fn candidate<'q>(
        &'q self,
        mut upstream: Option<&'q ResidentDnsUpstream>,
        mut trace: Option<&mut ResidentDnsTraceSummary>,
        mut remaining: usize,
    ) -> Candidate<'a> {
        loop {
            let _refresh = if budget::background() {
                let index = upstream.as_ref().map_or(u8::MAX, |u| u.index);
                Some(
                    self.plan
                        .prefetch
                        .as_ref()
                        .and_then(|p| p.reserve(index, self.plan.forwarders.resources))
                        .ok_or_else(|| Kind::Capacity.error("DNS refresh upstream busy"))?,
                )
            } else {
                None
            };
            // Every response rule transition consumes at least one hop,
            // including upstream -> group and group -> group transitions.
            let redirected = remaining < DNS_RESPONSE_REROUTE_LIMIT;
            let view_prefix = self.view_ecs.filter(|_| !redirected);
            let (mut wire, index, match_id, mut scope_reusable) = if let Some(current) = upstream {
                if remaining == 0 {
                    return Err(Kind::Policy.error(format!("dns.routing.response exceeded reroute limit of {DNS_RESPONSE_REROUTE_LIMIT}")));
                }
                remaining -= 1;
                if let Some(t) = trace.as_deref_mut() {
                    t.push_upstream_attempt(current);
                }
                self.plan.cache.record_upstream_exchange();
                let ecs = view_prefix;
                let patched = ecs
                    .map(|prefix| crate::edns::ecs_query(self.request, prefix))
                    .transpose()
                    .map_err(|e| Kind::Protocol.error(e))?;
                let exchange = Instant::now();
                let wire = ecs::exchange(
                    current,
                    patched.as_deref().unwrap_or(self.request.packet()),
                    self.plan,
                    self.context,
                );
                let result = if redirected {
                    ecs::REDIRECT.scope((), wire).await
                } else {
                    wire.await
                };
                Stage::Exchange.record(exchange);
                let (wire, scope_reusable) = result?;
                (
                    wire,
                    DnsRequestOutboundIndex(current.index),
                    current.scheme.requires_dns_response_id_match(),
                    scope_reusable,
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
                let exchange = Instant::now();
                let wire = request::forward_dns_asis_async(
                    self.original_dst,
                    self.request.packet(),
                    self.plan.mark,
                    transport,
                    &self.plan.forwarders,
                    self.context,
                )
                .await;
                Stage::Exchange.record(exchange);
                let wire = wire?;
                (wire, DnsRequestOutboundIndex::ASIS, true, true)
            };
            let validating = Instant::now();
            validate_dns_response_for_request(self.request, &wire, match_id)
                .map_err(|e| Kind::Protocol.error(e))?;
            if let Some(prefix) = view_prefix {
                let scope = crate::edns::finish_ecs(self.request, &mut wire, prefix)
                    .map_err(|e| Kind::Protocol.error(e))?;
                scope_reusable = scope.is_none_or(|bits| bits <= prefix.bits());
            } else if upstream.is_some() && wire[2] & 2 == 0 && self.request.packet()[11] != 0 {
                crate::edns::render_opt(self.request, &mut wire)
                    .map_err(|e| Kind::Protocol.error(e))?;
            }
            if wire[2] & 2 != 0 {
                record_truncation(self.plan);
            }
            if in_group()
                && !dns::hot_path::validate_candidate_sections(&wire).map_err(|e| {
                    Kind::Protocol.error(format!("invalid DNS candidate sections: {e}"))
                })?
            {
                return Err(Kind::Protocol.error("DNS upstream returned extended error"));
            }
            Stage::Validation.record(validating);
            let started = Instant::now();
            let action = routing::response_action(self.plan, &self.key.base, &wire, index)
                .map_err(|e| Kind::Policy.error(e))?;
            Stage::ResponsePolicy.record(started);
            if let Some(t) = trace.as_deref_mut() {
                t.set_response_action(action);
                t.add_routing_elapsed(started);
            }
            if self.key.emergency_epoch().is_some() {
                // Reject rules are still authoritative. An emergency response
                // cannot start another exchange through a failed group.
                return Ok(Decision::Final(Answer {
                    rejected: !emergency::accepted(self.plan, &self.key.base, &wire, action)?,
                    wire,
                    asis: false,
                    scope_reusable,
                }));
            }
            if let ResidentDnsResponseAction::Group(group) = action {
                if remaining == 0 {
                    return Err(Kind::Policy.error("DNS response group reroute limit exceeded"));
                }
                return Ok(Decision::Redirect {
                    group,
                    remaining,
                    usable: usable_response(&wire),
                });
            }
            if let ResidentDnsResponseAction::Upstream(next) = action {
                if let Some(t) = trace.as_deref_mut() {
                    t.reroutes += 1;
                }
                upstream = Some(next);
            } else {
                return Ok(Decision::Final(Answer {
                    wire,
                    rejected: matches!(action, ResidentDnsResponseAction::Reject),
                    asis: upstream.is_none(),
                    scope_reusable,
                }));
            }
        }
    }
}

fn failure_priority(result: &Candidate<'_>) -> u8 {
    match result {
        Ok(Decision::Redirect { .. }) => 5,
        Ok(Decision::Final(answer)) if answer.rejected => 4,
        Ok(Decision::Final(answer)) if answer.wire[3] & 15 != 2 => 3,
        Err(e) if !e.stale => 2,
        Ok(_) => 1,
        Err(_) => 0,
    }
}
